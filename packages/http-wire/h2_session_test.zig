const std = @import("std");
const h2 = @import("h2_session.zig");
const hpack = @import("hpack.zig");
const frame = @import("h2_frame.zig");
const field_rules = @import("field_rules.zig");
const testing = std.testing;
const Session = h2.Session;
const Event = h2.Event;
const Field = h2.Field;

const get = [_]Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":authority", .value = "example.com" },
    .{ .name = ":path", .value = "/" },
};
const post = [_]Field{.{ .name = ":method", .value = "POST" }} ++ get[1..].*;
const ok = [_]Field{.{ .name = ":status", .value = "200" }};

/// Writes frames as a peer that need not follow any rule.
const Wire = struct {
    bytes: std.ArrayList(u8) = .empty,
    storage: *hpack.TableStorage.Fixed(4096),
    encoder: hpack.Encoder,

    fn init() !Wire {
        const storage = try testing.allocator.create(hpack.TableStorage.Fixed(4096));
        return .{ .storage = storage, .encoder = .init(storage.storage(), 4096) };
    }

    fn deinit(wire: *Wire) void {
        wire.bytes.deinit(testing.allocator);
        testing.allocator.destroy(wire.storage);
    }

    fn raw(wire: *Wire, bytes: []const u8) !void {
        try wire.bytes.appendSlice(testing.allocator, bytes);
    }

    fn add(wire: *Wire, kind: frame.Type, flags: u8, stream: u31, payload: []const u8) !void {
        var header: [frame.header_len]u8 = undefined;
        (frame.Header{ .len = @intCast(payload.len), .type = kind, .flags = flags, .stream = stream }).write(&header);
        try wire.raw(&header);
        try wire.raw(payload);
    }

    fn preface(wire: *Wire) !void {
        try wire.raw(frame.client_preface);
        try wire.settings(&.{});
        try wire.add(.settings, frame.flag.ack, 0, "");
    }

    fn settings(wire: *Wire, values: []const frame.SettingValue) !void {
        var buffer: [frame.settingsLen(40)]u8 = undefined;
        try wire.raw(frame.writeSettings(values, &buffer));
    }

    fn block(wire: *Wire, fields: []const Field, out: []u8) ![]u8 {
        var len = try wire.encoder.beginBlock(out);
        for (fields) |field| len += try wire.encoder.encodeField(field, out[len..]);
        return out[0..len];
    }

    fn head(wire: *Wire, stream: u31, fields: []const Field, end_stream: bool) !void {
        var buffer: [frame.payload_len_min_limit]u8 = undefined;
        const flags = frame.flag.end_headers | if (end_stream) frame.flag.end_stream else 0;
        try wire.add(.headers, flags, stream, try wire.block(fields, &buffer));
    }

    fn word(wire: *Wire, kind: frame.Type, stream: u31, value: u32) !void {
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, value, .big);
        try wire.add(kind, 0, stream, &payload);
    }
};

/// Bodies of one repeated octet, by stream.
const Bodies = struct {
    left: [64]usize = @splat(0),
    end: enum { stream, trailers, never } = .stream,
    session: ?*Session = null,
    chunk_max: usize = std.math.maxInt(usize),
    reads: usize = 0,

    pub fn read(bodies: *Bodies, id: h2.StreamId, out: []u8) h2.Read {
        bodies.reads += 1;
        const left = &bodies.left[id % bodies.left.len];
        const len = @min(left.*, out.len, bodies.chunk_max);
        @memset(out[0..len], 'x');
        left.* -= len;
        if (left.* > 0) return .{ .data = .{ .len = len, .end = .more } };
        switch (bodies.end) {
            .stream => return .{ .data = .{ .len = len, .end = .stream } },
            .never => return if (len == 0) .blocked else .{ .data = .{ .len = len, .end = .more } },
            .trailers => {
                bodies.session.?.sendTrailers(id, &.{.{ .name = "x-sum", .value = "7" }}) catch return .failed;
                return .{ .data = .{ .len = len, .end = .body } };
            },
        }
    }
};

fn codeName(code: frame.ErrorCode) []const u8 {
    return std.enums.tagName(frame.ErrorCode, code) orelse "unknown";
}

/// A session under test, with a readable log of its events and frames.
const Subject = struct {
    session: *Session,
    log: std.ArrayList(u8) = .empty,
    bodies: Bodies = .{},
    /// How each request is answered at the end of its head.
    answer: enum { none, empty, body } = .none,
    decoder_storage: *hpack.TableStorage.Fixed(4096),
    decoder: hpack.Decoder,
    scratch: []u8,
    log_fields: bool = false,
    log_window_updates: bool = false,

    fn init(role: h2.Role, options: h2.Options) !Subject {
        const storage = try testing.allocator.create(hpack.TableStorage.Fixed(4096));
        errdefer testing.allocator.destroy(storage);
        return .{
            .session = try .create(testing.allocator, role, options),
            .decoder_storage = storage,
            .decoder = .init(storage.storage()),
            .scratch = try testing.allocator.alloc(u8, 70_000),
        };
    }

    fn deinit(subject: *Subject) void {
        subject.session.release();
        subject.log.deinit(testing.allocator);
        testing.allocator.free(subject.scratch);
        testing.allocator.destroy(subject.decoder_storage);
    }

    fn print(subject: *Subject, comptime format: []const u8, args: anytype) !void {
        if (subject.log.items.len > 0) try subject.log.append(testing.allocator, ' ');
        try subject.log.print(testing.allocator, format, args);
    }

    fn feed(subject: *Subject, bytes: []const u8) !void {
        var rest = bytes;
        while (try subject.session.receive(&rest)) |event| try subject.note(event);
        try testing.expectEqual(0, rest.len);
    }

    fn note(subject: *Subject, event: Event) !void {
        switch (event) {
            .head => |head| try subject.print("head{d}", .{head.stream}),
            .field => |field| if (subject.log_fields) {
                try subject.print("{s}:{d}{s}", .{ field.name, field.value.len, if (field.truncated) "+" else "" });
            },
            .head_end => |head| {
                try subject.print("{t}{d}{s}{s}", .{
                    head.kind,
                    head.stream,
                    if (head.end_stream) "/end" else "",
                    if (head.too_large) "/large" else "",
                });
                if (head.kind != .request) return;
                switch (subject.answer) {
                    .none => {},
                    .empty => try subject.session.respond(head.stream, &ok, .none),
                    .body => try subject.session.respond(head.stream, &ok, .source),
                }
            },
            .data => |data| try subject.print("data{d}:{d}", .{ data.stream, data.bytes.len }),
            .data_end => |end| try subject.print("end{d}", .{end.stream}),
            .reset => |reset| try subject.print("reset{d}={s}", .{ reset.stream, codeName(reset.code) }),
            .end_sent => |end| try subject.print("sent{d}", .{end.stream}),
            .closed => |closed| try subject.print("closed{d}={s}{s}", .{ closed.stream, codeName(closed.code), if (closed.by_peer) "/peer" else "" }),
            .settings_acknowledged => try subject.print("acked", .{}),
            .goaway => |goaway| try subject.print("goaway{d}={s}", .{ goaway.last_stream, codeName(goaway.code) }),
        }
    }

    /// Takes all output and logs each frame in capitals.
    fn drain(subject: *Subject) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        while (true) {
            const bytes = try subject.session.output(&subject.bodies);
            if (bytes.len == 0) break;
            // A transport takes what it can.
            const len = @min(bytes.len, 1000);
            try out.appendSlice(testing.allocator, bytes[0..len]);
            subject.session.sent(len);
        }
        var rest: []const u8 = out.items;
        if (std.mem.startsWith(u8, rest, frame.client_preface)) rest = rest[frame.client_preface.len..];
        while (rest.len > 0) {
            const header: frame.Header = .parse(rest[0..frame.header_len]);
            const payload = rest[frame.header_len..][0..header.len];
            rest = rest[frame.header_len + payload.len ..];
            const ended = if (header.has(frame.flag.end_stream)) "/end" else "";
            switch (header.type) {
                .data => try subject.print("DATA{d}:{d}{s}", .{ header.stream, header.len, ended }),
                .headers => {
                    const priority_len: usize = if (header.has(frame.flag.priority)) frame.Priority.len else 0;
                    try subject.print("HEADERS{d}{s}{s}", .{ header.stream, ended, if (priority_len > 0) "/priority" else "" });
                    try subject.decode(payload[priority_len..]);
                },
                .continuation => {
                    try subject.print("CONTINUATION{d}", .{header.stream});
                    try subject.decode(payload);
                },
                .rst_stream => try subject.print("RST{d}={s}", .{ header.stream, codeName(frame.readErrorCode(payload[0..4])) }),
                .settings => try subject.print("SETTINGS{s}", .{if (header.has(frame.flag.ack)) "/ack" else ""}),
                .ping => try subject.print("PING{s}", .{if (header.has(frame.flag.ack)) "/ack" else ""}),
                .goaway => {
                    const goaway = try frame.GoAway.parse(payload);
                    try subject.print("GOAWAY{d}={s}", .{ goaway.last_stream, codeName(goaway.code) });
                },
                .window_update => if (subject.log_window_updates) {
                    try subject.print("WINDOW{d}+{d}", .{ header.stream, frame.readStream(payload[0..4]) });
                },
                else => return error.UnexpectedFrame,
            }
        }
        while (subject.session.takeEvent()) |event| try subject.note(event);
    }

    fn decode(subject: *Subject, payload: []const u8) !void {
        var rest = payload;
        while (try subject.decoder.next(&rest, subject.scratch)) |decoded| if (subject.log_fields) {
            try subject.print("{s}={d}", .{ decoded.field.name, decoded.field.value.len });
        };
    }

    fn expect(subject: *Subject, expected: []const u8) !void {
        try testing.expectEqualStrings(expected, subject.log.items);
        subject.log.clearRetainingCapacity();
    }
};

const Pair = struct {
    wire: Wire,
    subject: Subject,

    /// A server that has exchanged settings with the peer.
    fn server(options: h2.Options) !Pair {
        var pair: Pair = .{ .wire = try .init(), .subject = undefined };
        errdefer pair.wire.deinit();
        pair.subject = try .init(.server, options);
        errdefer pair.subject.deinit();
        try pair.wire.preface();
        try pair.run();
        try pair.subject.expect("acked SETTINGS SETTINGS/ack");
        return pair;
    }

    /// A client with one open request on stream 1.
    fn client(options: h2.Options, method: []const u8) !Pair {
        var pair: Pair = .{ .wire = try .init(), .subject = undefined };
        errdefer pair.wire.deinit();
        pair.subject = try .init(.client, options);
        errdefer pair.subject.deinit();
        try pair.wire.settings(&.{});
        try pair.wire.add(.settings, frame.flag.ack, 0, "");
        const fields = [_]Field{.{ .name = ":method", .value = method }} ++
            if (std.mem.eql(u8, method, "CONNECT")) [_]Field{ get[2], .{ .name = "x", .value = "" }, .{ .name = "y", .value = "" } } else get[1..].*;
        try testing.expectEqual(1, try pair.subject.session.request(&fields, .{}));
        try pair.run();
        try pair.subject.expect("acked SETTINGS HEADERS1/end SETTINGS/ack sent1");
        return pair;
    }

    fn deinit(pair: *Pair) void {
        pair.wire.deinit();
        pair.subject.deinit();
    }

    /// Feeds what the peer wrote and then takes all output.
    fn run(pair: *Pair) !void {
        try pair.subject.feed(pair.wire.bytes.items);
        pair.wire.bytes.clearRetainingCapacity();
        try pair.subject.drain();
    }

    fn expect(pair: *Pair, expected: []const u8) !void {
        try pair.run();
        try pair.subject.expect(expected);
    }
};

test "a request, its body and trailers, and the response" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    pair.subject.answer = .body;
    pair.subject.bodies = .{ .end = .trailers, .session = pair.subject.session };
    pair.subject.bodies.left[1] = 3000;
    pair.subject.log_fields = true;
    try pair.wire.head(1, &post, false);
    try pair.wire.add(.data, 0, 1, "hello");
    try pair.wire.head(1, &.{.{ .name = "x-end", .value = "1" }}, true);
    try pair.expect("head1 :method:4 :scheme:5 :authority:11 :path:1 request1 data1:5 head1 x-end:1 trailers1/end" ++
        " HEADERS1 :status=3 DATA1:3000 HEADERS1/end x-sum=1 sent1 closed1=no_error");
}

test "input may be cut anywhere without changing a single event" {
    var wire: Wire = try .init();
    defer wire.deinit();
    try wire.preface();
    try wire.head(1, &post, false);
    try wire.add(.data, frame.flag.padded | frame.flag.end_stream, 1, "\x03helloxxx");
    var buffer: [256]u8 = undefined;
    const block = try wire.block(&(get ++ .{Field{ .name = "x-long-name", .value = "a longer value" }}), &buffer);
    try wire.add(.headers, frame.flag.priority | frame.flag.padded, 3, try std.mem.concat(testing.allocator, u8, &.{}));
    wire.bytes.items.len -= frame.header_len;
    var payload: [64]u8 = undefined;
    const first = try std.fmt.bufPrint(&payload, "\x02\x00\x00\x00\x00\x10{s}..", .{block[0..10]});
    try wire.add(.headers, frame.flag.priority | frame.flag.padded, 3, first);
    try wire.add(.continuation, 0, 3, block[10..11]);
    try wire.add(.continuation, 0, 3, "");
    try wire.add(.continuation, frame.flag.end_headers, 3, block[11..]);
    try wire.word(.rst_stream, 3, 8);
    try wire.add(.goaway, 0, 0, "\x00\x00\x00\x00\x00\x00\x00\x00debug");

    const expected = "acked head1 :method:4 :scheme:5 :authority:11 :path:1 request1 data1:5 end1" ++
        " head3 :method:3 :scheme:5 :authority:11 :path:1 x-long-name:14 request3 reset3=cancel closed3=cancel/peer goaway0=no_error";
    for ([_]usize{ 10_000, 100, 17, 5, 2, 1 }) |piece_len| {
        var subject: Subject = try .init(.server, .{});
        defer subject.deinit();
        subject.log_fields = true;
        var pieces = std.mem.window(u8, wire.bytes.items, piece_len, piece_len);
        while (pieces.next()) |piece| try subject.feed(piece);
        // Data arrives in as many pieces as the input.
        const whole = "data1:5";
        if (piece_len < 17) {
            const at = std.mem.indexOf(u8, subject.log.items, "data1").?;
            const after = std.mem.indexOf(u8, subject.log.items, " end1").?;
            try subject.log.replaceRange(testing.allocator, at, after - at, whole);
        }
        try subject.expect(expected);
    }
}

test "the connection preface is exact and starts with SETTINGS" {
    var subject: Subject = try .init(.server, .{});
    defer subject.deinit();
    try testing.expectError(error.BadPreface, subject.feed("PRI * HTTP/1.1\r\n"));

    var wire: Wire = try .init();
    defer wire.deinit();
    try wire.raw(frame.client_preface);
    try wire.add(.ping, 0, 0, "12345678");
    var other: Subject = try .init(.server, .{});
    defer other.deinit();
    try other.feed(wire.bytes.items);
    try other.drain();
    try other.expect("SETTINGS GOAWAY0=protocol_error");
    try testing.expect(other.session.isFinished());
}

const Case = struct { name: []const u8, write: *const fn (*Wire) anyerror!void, expected: []const u8 };

fn expectCases(options: h2.Options, answer: @FieldType(Subject, "answer"), cases: []const Case) !void {
    for (cases) |case| {
        errdefer std.debug.print("case: {s}\n", .{case.name});
        var pair: Pair = try .server(options);
        defer pair.deinit();
        pair.subject.answer = answer;
        try case.write(&pair.wire);
        try pair.expect(case.expected);
        const failed = std.mem.indexOf(u8, case.expected, "GOAWAY") != null;
        try testing.expectEqual(failed, pair.subject.session.isFinished());
        if (failed) {
            // Nothing after a connection error has any effect.
            try pair.wire.add(.ping, 0, 0, "12345678");
            try pair.expect("");
        }
    }
}

test "frames that break the connection" {
    try expectCases(.{}, .none, &.{
        .{ .name = "frame too long", .expected = "GOAWAY0=frame_size_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.data, 0, 1, &@as([16385]u8, @splat(0)));
            }
        }.f },
        .{ .name = "even stream", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(2, &get, true);
            }
        }.f },
        .{ .name = "DATA on an idle stream", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.data, 0, 1, "x");
            }
        }.f },
        .{ .name = "RST_STREAM on an idle stream", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.word(.rst_stream, 1, 8);
            }
        }.f },
        .{ .name = "WINDOW_UPDATE on an idle stream", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.word(.window_update, 1, 8);
            }
        }.f },
        .{ .name = "WINDOW_UPDATE of zero", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.word(.window_update, 0, 0);
            }
        }.f },
        .{ .name = "connection window overflow", .expected = "GOAWAY0=flow_control_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.word(.window_update, 0, frame.window_max);
            }
        }.f },
        .{ .name = "CONTINUATION alone", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.continuation, frame.flag.end_headers, 1, "\x82");
            }
        }.f },
        .{ .name = "frame inside a field section", .expected = "head1 GOAWAY1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.headers, 0, 1, "\x82");
                try w.add(.ping, 0, 0, "12345678");
            }
        }.f },
        .{ .name = "CONTINUATION of another stream", .expected = "head1 GOAWAY1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.headers, 0, 1, "\x82");
                try w.add(.continuation, frame.flag.end_headers, 3, "\x82");
            }
        }.f },
        .{ .name = "bad compression", .expected = "head1 GOAWAY1=compression_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.headers, frame.flag.end_headers, 1, "\x82\x80");
            }
        }.f },
        .{ .name = "block that ends inside a field", .expected = "head1 GOAWAY1=compression_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.headers, frame.flag.end_headers, 1, "\x82\x00\x05ab");
            }
        }.f },
        .{ .name = "padding beyond the frame", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.headers, frame.flag.end_headers | frame.flag.padded, 1, "\x02\x82");
            }
        }.f },
        .{ .name = "HEADERS that depend on themselves", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.headers, frame.flag.end_headers | frame.flag.priority, 1, "\x00\x00\x00\x01\x10\x82");
            }
        }.f },
        .{ .name = "PRIORITY that depends on itself", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.priority, 0, 1, "\x00\x00\x00\x01\x10");
            }
        }.f },
        .{ .name = "PRIORITY of a wrong length", .expected = "GOAWAY0=frame_size_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.priority, 0, 1, "\x00\x00\x00\x03");
            }
        }.f },
        .{ .name = "PUSH_PROMISE", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.push_promise, frame.flag.end_headers, 1, "\x00\x00\x00\x02\x82");
            }
        }.f },
        .{ .name = "second SETTINGS acknowledgement", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.add(.settings, frame.flag.ack, 0, "");
            }
        }.f },
        .{ .name = "setting out of range", .expected = "GOAWAY0=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.settings(&.{.{ .id = .max_frame_size, .value = 100 }});
            }
        }.f },
        .{ .name = "initial window out of range", .expected = "GOAWAY0=flow_control_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.settings(&.{.{ .id = .initial_window_size, .value = 1 << 31 }});
            }
        }.f },
        .{ .name = "initial window overflows a stream", .expected = "head1 request1/end GOAWAY1=flow_control_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &get, true);
                try w.word(.window_update, 1, frame.window_max - frame.default_window);
                try w.settings(&.{.{ .id = .initial_window_size, .value = frame.default_window + 1 }});
            }
        }.f },
        .{ .name = "DATA after END_STREAM", .expected = "head1 request1/end GOAWAY1=stream_closed", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &get, true);
                try w.add(.data, 0, 1, "x");
            }
        }.f },
        .{ .name = "HEADERS after END_STREAM", .expected = "head1 request1/end GOAWAY1=stream_closed", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &get, true);
                try w.head(1, &get, true);
            }
        }.f },
        .{ .name = "DATA after RST_STREAM", .expected = "head1 request1 reset1=cancel closed1=cancel/peer GOAWAY1=stream_closed", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &post, false);
                try w.word(.rst_stream, 1, 8);
                try w.add(.data, 0, 1, "x");
            }
        }.f },
        .{ .name = "HEADERS after RST_STREAM", .expected = "head1 request1 reset1=cancel closed1=cancel/peer GOAWAY1=stream_closed", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &post, false);
                try w.word(.rst_stream, 1, 8);
                try w.head(1, &post, false);
            }
        }.f },
    });
}

test "closed streams are remembered after the response too" {
    for ([_]frame.Type{ .data, .headers }) |kind| {
        var pair: Pair = try .server(.{});
        defer pair.deinit();
        pair.subject.answer = .empty;
        for ([_]u31{ 1, 3 }) |id| {
            try pair.wire.head(id, &get, true);
            try pair.run();
        }
        try pair.expect("head1 request1/end HEADERS1/end sent1 closed1=no_error head3 request3/end HEADERS3/end sent3 closed3=no_error");
        // These may still arrive for a closed stream.
        try pair.wire.word(.window_update, 1, 5);
        try pair.wire.word(.rst_stream, 1, 8);
        try pair.wire.add(.priority, 0, 1, "\x00\x00\x00\x03\x10");
        try pair.expect("");
        if (kind == .data) try pair.wire.add(.data, 0, 1, "x") else try pair.wire.head(1, &get, true);
        try pair.expect("GOAWAY3=stream_closed");
    }
}

test "frames that race with our own reset are ignored but still counted" {
    var pair: Pair = try .server(.{ .auto_credit = false });
    defer pair.deinit();
    const session = pair.subject.session;
    try pair.wire.head(1, &post, false);
    try pair.expect("head1 request1");
    try session.reset(1, .cancel);
    // The frame is queued: nothing of the stream is reported any more.
    try pair.subject.feed("");
    try pair.wire.add(.data, 0, 1, &@as([1000]u8, @splat('x')));
    try pair.subject.feed(pair.wire.bytes.items);
    pair.wire.bytes.clearRetainingCapacity();
    try testing.expectEqual(65535 - 1000, session.connectionReceiveWindow());
    try pair.expect("RST1=cancel closed1=cancel");
    for (0..33) |_| try pair.wire.add(.data, 0, 1, &@as([1000]u8, @splat('x')));
    try pair.wire.head(1, &.{.{ .name = "x", .value = "y" }}, true);
    pair.subject.log_window_updates = true;
    // Credit returns by itself, since no one else can give it back.
    try pair.expect("WINDOW0+33000");
    // The tables stayed in step.
    pair.subject.log_fields = true;
    try pair.wire.head(3, &.{ get[0], get[1], get[2], get[3], .{ .name = "x", .value = "y" } }, true);
    try pair.expect("head3 :method:3 :scheme:5 :authority:11 :path:1 x:1 request3/end");
}

test "requests that break a rule cost only their stream" {
    const bad = [_]struct { []const Field, bool }{
        .{ get[0..3], true },
        .{ &(get ++ .{Field{ .name = "X", .value = "a" }}), true },
        .{ &(get ++ .{Field{ .name = "a b", .value = "a" }}), true },
        .{ &(get ++ .{Field{ .name = "x", .value = "a\r\nb" }}), true },
        .{ &(get ++ .{Field{ .name = "x", .value = "a\x00" }}), true },
        .{ &(get ++ .{Field{ .name = "x", .value = " a" }}), true },
        .{ &(get ++ .{Field{ .name = "connection", .value = "close" }}), true },
        .{ &(get ++ .{Field{ .name = "content-length", .value = "5" }}), true },
        .{ &(get ++ .{Field{ .name = "x", .value = "a" }} ++ .{get[0]}), true },
    };
    for (bad) |case| {
        var pair: Pair = try .server(.{});
        defer pair.deinit();
        // The bad section also inserts a field that the next one refers to.
        const Fields = std.ArrayList(Field);
        var fields: Fields = .empty;
        defer fields.deinit(testing.allocator);
        try fields.appendSlice(testing.allocator, case[0]);
        try fields.append(testing.allocator, .{ .name = "x-later", .value = "kept" });
        try pair.wire.head(1, fields.items, case[1]);
        try pair.expect("head1 RST1=protocol_error closed1=protocol_error");
        pair.subject.log_fields = true;
        try pair.wire.head(3, &(get ++ .{Field{ .name = "x-later", .value = "kept" }}), true);
        try pair.expect("head3 :method:3 :scheme:5 :authority:11 :path:1 x-later:4 request3/end");
    }
}

test "messages that go wrong after the head cost only their stream" {
    try expectCases(.{}, .none, &.{
        .{ .name = "body longer than announced", .expected = "head1 request1 data1:2 RST1=protocol_error closed1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &(post ++ .{Field{ .name = "content-length", .value = "3" }}), false);
                try w.add(.data, 0, 1, "ab");
                try w.add(.data, 0, 1, "cd");
            }
        }.f },
        .{ .name = "body shorter than announced", .expected = "head1 request1 data1:2 RST1=protocol_error closed1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &(post ++ .{Field{ .name = "content-length", .value = "3" }}), false);
                try w.add(.data, frame.flag.end_stream, 1, "ab");
            }
        }.f },
        .{ .name = "trailers without END_STREAM", .expected = "head1 request1 RST1=protocol_error closed1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &post, false);
                try w.head(1, &.{.{ .name = "x", .value = "y" }}, false);
            }
        }.f },
        .{ .name = "pseudo-header in trailers", .expected = "head1 request1 head1 RST1=protocol_error closed1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &post, false);
                try w.head(1, &.{.{ .name = ":path", .value = "/" }}, true);
            }
        }.f },
        .{ .name = "trailers in a tunnel", .expected = "head1 request1 data1:1 RST1=protocol_error closed1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &.{ .{ .name = ":method", .value = "CONNECT" }, get[2] }, false);
                try w.add(.data, 0, 1, "x");
                try w.head(1, &.{.{ .name = "x", .value = "y" }}, true);
            }
        }.f },
        .{ .name = "stream WINDOW_UPDATE of zero", .expected = "head1 request1 RST1=protocol_error closed1=protocol_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &post, false);
                try w.word(.window_update, 1, 0);
            }
        }.f },
        .{ .name = "stream window overflow", .expected = "head1 request1 RST1=flow_control_error closed1=flow_control_error", .write = struct {
            fn f(w: *Wire) !void {
                try w.head(1, &post, false);
                try w.word(.window_update, 1, frame.window_max);
            }
        }.f },
    });
}

test "a list over the limit is reported as such and leaves the tables in step" {
    const long: [20_000]u8 = @splat('v');
    const Large = struct { h2.Options, []const Field, []const u8 };
    const entry: Field = .{ .name = "x", .value = "12345" };
    const cases = [_]Large{
        .{ .{ .header_list_max = 252 }, &(get ++ .{entry} ++ .{entry}), " x:5 request1/end/large" },
        .{ .{ .header_list_max = 253 }, &(get ++ .{entry} ++ .{entry}), " x:5 x:5 request1/end" },
        .{ .{ .fields_max = 5 }, &(get ++ .{entry} ++ .{entry}), " x:5 request1/end/large" },
        .{ .{ .fields_max = 6 }, &(get ++ .{entry} ++ .{entry}), " x:5 x:5 request1/end" },
        .{ .{ .field_bytes_max = 4096 }, &(get ++ .{Field{ .name = "y", .value = long[0..4096] }} ++ .{entry}), " y:4095+ request1/end/large" },
        .{ .{ .field_bytes_max = 4096 }, &(get ++ @as([2]Field, @splat(.{ .name = "y", .value = long[0..4096] })) ++ .{entry}), " y:4095+ request1/end/large" },
        .{ .{ .field_bytes_max = 4097 }, &(get ++ .{Field{ .name = "y", .value = long[0..4096] }} ++ .{entry}), " y:4096 x:5 request1/end" },
    };
    for (cases) |case| {
        var pair: Pair = try .server(case[0]);
        defer pair.deinit();
        pair.subject.log_fields = true;
        try pair.wire.head(1, case[1], true);
        var expected: [200]u8 = undefined;
        const start = "head1 :method:3 :scheme:5 :authority:11 :path:1";
        try pair.expect(try std.fmt.bufPrint(&expected, start ++ "{s}", .{case[2]}));
        // `x` was inserted while it was not reported.
        try pair.wire.head(3, &(get[0..4].* ++ .{entry}), true);
        try testing.expect(pair.wire.bytes.items.len < 20);
        try pair.expect("head3 :method:3 :scheme:5 :authority:11 :path:1 x:5 request3/end");
    }
    // A path that is too long is itself reported, so it can be answered as such.
    var pair: Pair = try .server(.{ .field_bytes_max = 4096 });
    defer pair.deinit();
    pair.subject.log_fields = true;
    try pair.wire.raw(&.{});
    var fields = get;
    fields[3].value = "/" ++ long[0..9000];
    try pair.wire.head(1, &fields, true);
    try pair.expect("head1 :method:3 :scheme:5 :authority:11 :path:4096+ request1/end/large");
}

test "a small encoding costs no more than the limit on its list" {
    const strings = @import("prefix_coding.zig");
    const Attack = struct { []const u8, enum { request, refused, ignored, reset }, []const u8 };
    const cases = [_]Attack{
        .{ "a request over the limit", .request, "head3 request3/end/large" },
        .{ "a request over the stream limit", .refused, "RST3=refused_stream" },
        .{ "a request after GOAWAY", .ignored, "" },
        .{ "a request that was reset", .reset, "head3 RST3=protocol_error closed3=protocol_error" },
    };
    for (cases) |case| {
        errdefer std.debug.print("case: {s}\n", .{case[0]});
        var wire: Wire = try .init();
        defer wire.deinit();
        var subject: Subject = try .init(.server, .{ .streams_max = if (case[1] == .refused) 1 else 3 });
        defer subject.deinit();
        try wire.raw(frame.client_preface);
        try wire.settings(&.{});
        try wire.head(1, &get, true);
        try subject.feed(wire.bytes.items);
        if (case[1] == .ignored) try subject.session.goAway(1, .no_error);
        try subject.drain();
        subject.log.clearRetainingCapacity();

        // One entry of 4000 octets, then a reference to it per octet, in the
        // largest section that is accepted.
        var payload: [frame.payload_len_min_limit]u8 = @splat(0xbe);
        var len: usize = 0;
        for ([_][]const u8{ "\x82\x87\x84\x41\x01a", if (case[1] == .reset) "\x00\x01A\x00" else "", "\x40" }) |part| {
            @memcpy(payload[len..][0..part.len], part);
            len += part.len;
        }
        len += strings.encodeString(7, 0, "x", payload[len..]);
        len += strings.encodeString(7, 0, &@as([4000]u8, @splat('v')), payload[len..]);
        wire.bytes.clearRetainingCapacity();
        try wire.add(.headers, frame.flag.end_stream, 3, &payload);
        @memset(&payload, 0xbe);
        for (1..9) |index| try wire.add(.continuation, if (index == 8) frame.flag.end_headers else 0, 3, &payload);

        const before = field_rules.octets_examined;
        try subject.feed(wire.bytes.items);
        const examined = field_rules.octets_examined - before;
        try subject.drain();
        try subject.expect(case[2]);
        // The list is 590 MB long. Without a stream none of it matters.
        const limit: u64 = switch (case[1]) {
            .request => (h2.Options{}).header_list_max,
            .refused, .ignored => 0,
            .reset => 100,
        };
        try testing.expect(examined <= limit);
        try testing.expect(case[1] != .request or examined > limit / 2);
        // The compression state is still in step.
        if (case[1] == .ignored or case[1] == .refused) continue;
        wire.bytes.clearRetainingCapacity();
        try wire.add(.headers, frame.flag.end_headers | frame.flag.end_stream, 5, "\x82\x87\x84\x41\x01a\xbf");
        subject.log_fields = true;
        try subject.feed(wire.bytes.items);
        try subject.expect("head5 :method:3 :scheme:5 :path:1 :authority:1 x:4000 request5/end");
    }
}

test "a list over the limit is refused as such whatever follows the limit" {
    const filler: Field = .{ .name = "x", .value = "12345" };
    const cases = [_]struct { []const Field, []const u8 }{
        // Fields that the head needs, and ones that would break a small list.
        .{ &(get[0..2].* ++ [_]Field{ get[3], filler, .{ .name = "host", .value = "a" } }), " request1/end/large" },
        .{ &(get[0..3].* ++ [_]Field{ get[3], filler, .{ .name = "x", .value = "a\nb" } }), " request1/end/large" },
        .{ &(get ++ [_]Field{ filler, .{ .name = ":path", .value = "/" } }), " RST1=protocol_error closed1=protocol_error" },
    };
    for (cases) |case| {
        var pair: Pair = try .server(.{ .fields_max = 3 });
        defer pair.deinit();
        try pair.wire.head(1, case[0], true);
        try pair.run();
        try testing.expectEqualStrings(case[1], pair.subject.log.items["head1".len..]);
    }
}

test "a response head or trailers over the limit never complete a message" {
    const x: Field = .{ .name = "x", .value = "" };
    const filler: [300]Field = @splat(x);
    // Fields that are errors within the limit, and one that is not.
    for ([_]Field{ .{ .name = "connection", .value = "x" }, .{ .name = "content-length", .value = "9" }, x }) |last| {
        errdefer std.debug.print("last field: {s}\n", .{last.name});
        const fields = filler ++ .{last};
        var server: Pair = try .server(.{});
        defer server.deinit();
        try server.wire.head(1, &post, false);
        try server.wire.add(.data, 0, 1, "hi");
        try server.wire.head(1, &fields, true);
        try server.expect("head1 request1 data1:2 head1 RST1=enhance_your_calm closed1=enhance_your_calm");
        // The connection and its tables go on.
        try server.wire.head(3, &(get ++ .{x}), true);
        try server.expect("head3 request3/end");

        for ([_][]const u8{ "trailers", "200", "103" }, [_][]const u8{ "head1 response1 data1:2 ", "", "" }) |kind, before| {
            var client: Pair = try .client(.{ .drop_invalid_fields = true }, "GET");
            defer client.deinit();
            if (before.len > 0) {
                try client.wire.head(1, &ok, false);
                try client.wire.add(.data, 0, 1, "hi");
                try client.wire.head(1, &fields, true);
            } else {
                try client.wire.head(1, &(.{Field{ .name = ":status", .value = kind }} ++ fields), !std.mem.eql(u8, kind, "103"));
            }
            var expected: [128]u8 = undefined;
            try client.expect(try std.fmt.bufPrint(&expected, "{s}head1 RST1=enhance_your_calm closed1=enhance_your_calm", .{before}));
        }
    }
}

test "too many streams are refused before the limit is acknowledged and an error after" {
    var wire: Wire = try .init();
    defer wire.deinit();
    var subject: Subject = try .init(.server, .{ .streams_max = 2, .settings = &.{.{ .id = .max_concurrent_streams, .value = 2 }} });
    defer subject.deinit();
    try wire.raw(frame.client_preface);
    try wire.settings(&.{});
    for ([_]u31{ 1, 3, 5, 7 }) |id| try wire.head(id, &get, true);
    try subject.feed(wire.bytes.items);
    try subject.drain();
    try subject.expect("head1 request1/end head3 request3/end SETTINGS SETTINGS/ack RST5=refused_stream RST7=refused_stream");
    // A finished stream makes room.
    try subject.session.respond(1, &ok, .none);
    try subject.drain();
    try subject.expect("HEADERS1/end sent1 closed1=no_error");
    wire.bytes.clearRetainingCapacity();
    try wire.add(.settings, frame.flag.ack, 0, "");
    try wire.head(9, &get, true);
    try wire.head(11, &get, true);
    try subject.feed(wire.bytes.items);
    try subject.drain();
    try subject.expect("acked head9 request9/end GOAWAY11=protocol_error");
}

test "rapid resets stop new streams and leave open ones alone" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    const session = pair.subject.session;
    session.now_ns = 1_000_000_000;
    try pair.wire.head(1, &post, false);
    try pair.run();
    var id: u31 = 3;
    // The burst, and ten more a second later.
    for ([_]usize{ 50, 10 }) |count| {
        for (0..count) |_| {
            try pair.wire.head(id, &get, true);
            try pair.wire.word(.rst_stream, id, 8);
            id += 2;
        }
        try pair.run();
        try testing.expect(std.mem.indexOf(u8, pair.subject.log.items, "GOAWAY") == null);
        session.now_ns += 1_000_000_000;
    }
    session.now_ns -= 1_000_000_000;
    pair.subject.log.clearRetainingCapacity();
    try pair.wire.head(id, &get, true);
    try pair.wire.word(.rst_stream, id, 8);
    try pair.wire.head(id + 2, &get, true);
    var expected: [128]u8 = undefined;
    try pair.expect(try std.fmt.bufPrint(&expected, "head{d} request{d}/end reset{d}=cancel closed{d}=cancel/peer GOAWAY{d}=enhance_your_calm", .{ id, id, id, id, id }));
    try testing.expect(!session.isFinished());
    try pair.wire.add(.data, frame.flag.end_stream, 1, "x");
    try pair.expect("data1:1 end1");
    try session.respond(1, &ok, .none);
    try pair.expect("HEADERS1/end sent1 closed1=no_error");
    try testing.expect(session.isFinished());
}

test "streams that the client makes us reset are limited in the same way" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    var id: u31 = 1;
    for (0..50) |_| {
        try pair.wire.head(id, &post, false);
        try pair.wire.word(.window_update, id, 0);
        id += 2;
        try pair.run();
    }
    try testing.expect(std.mem.indexOf(u8, pair.subject.log.items, "GOAWAY") == null);
    try testing.expectEqual(50, std.mem.count(u8, pair.subject.log.items, "RST"));
    pair.subject.log.clearRetainingCapacity();
    try pair.wire.head(id, &post, false);
    try pair.wire.word(.window_update, id, 0);
    try pair.wire.head(id + 2, &post, false);
    try pair.expect("head101 request101 RST101=protocol_error GOAWAY101=enhance_your_calm closed101=protocol_error");
}

test "CONTINUATION floods end the connection by count and by size" {
    for ([_]struct { h2.Options, usize, usize, bool }{
        .{ .{}, 8, 10, false },
        .{ .{}, 9, 10, true },
        .{ .{}, 9, 0, true },
        .{ .{ .header_block_max = 100 }, 8, 12, false },
        .{ .{ .header_block_max = 100 }, 8, 13, true },
    }) |case| {
        var pair: Pair = try .server(case[0]);
        defer pair.deinit();
        var buffer: [64]u8 = undefined;
        const block = try pair.wire.block(&get, &buffer);
        try testing.expect(block.len <= 20);
        // References to a static entry fill the rest of the section.
        try pair.wire.add(.headers, frame.flag.end_stream, 1, block);
        const padding = @as([100]u8, @splat(0x90));
        for (1..case[1] + 1) |index| {
            const last = index == case[1];
            try pair.wire.add(.continuation, if (last) frame.flag.end_headers else 0, 1, padding[0..if (last and case[2] == 12) 100 - block.len - 7 * 12 else case[2]]);
        }
        try pair.expect(if (case[3]) "head1 GOAWAY1=enhance_your_calm" else "head1 request1/end");
    }
}

test "every kind of idle frame is counted, and body progress pays for it" {
    const Kind = enum { ping, ping_ack, settings, priority, window_update, unknown, empty_data, ignored_head, ignored_data };
    for (std.enums.values(Kind)) |kind| {
        errdefer std.debug.print("kind: {t}\n", .{kind});
        // The preface used one.
        var pair: Pair = try .server(.{ .idle_frames = .{ .burst = 21, .per_second = 10 } });
        defer pair.deinit();
        const session = pair.subject.session;
        session.now_ns = std.time.ns_per_s;
        try pair.wire.head(1, &post, false);
        try pair.run();
        try session.reset(1, .cancel);
        try pair.wire.head(3, &post, false);
        try pair.run();
        session.idle_frames.tokens = 20;
        session.idle_frames.refilled_ns = session.now_ns;
        pair.subject.log.clearRetainingCapacity();
        for ([_]usize{ 20, 10, 1 }, 0..) |count, round| {
            for (0..count) |_| switch (kind) {
                .ping => try pair.wire.add(.ping, 0, 0, "12345678"),
                .ping_ack => try pair.wire.add(.ping, frame.flag.ack, 0, "12345678"),
                .settings => try pair.wire.settings(&.{}),
                .priority => try pair.wire.add(.priority, 0, 9, "\x00\x00\x00\x00\x00"),
                .window_update => try pair.wire.word(.window_update, 0, 1),
                .unknown => try pair.wire.add(@fromBackingInt(0xbe), 0, 0, "abc"),
                .empty_data => try pair.wire.add(.data, 0, 3, ""),
                .ignored_head => try pair.wire.head(1, &.{}, true),
                .ignored_data => try pair.wire.add(.data, 0, 1, "x"),
            };
            try pair.run();
            const failed = std.mem.indexOf(u8, pair.subject.log.items, "GOAWAY3=enhance_your_calm") != null;
            try testing.expectEqual(round == 2, failed);
            // Ten more are allowed after a second.
            if (round == 0) session.now_ns += std.time.ns_per_s;
        }
    }

    var pair: Pair = try .server(.{ .idle_frames = .{ .burst = 21, .per_second = 0 } });
    defer pair.deinit();
    pair.subject.answer = .body;
    pair.subject.bodies.left[1] = 40 * 1024;
    try pair.wire.head(1, &get, true);
    for (0..20) |_| try pair.wire.word(.window_update, 0, 1);
    try pair.run();
    try testing.expectEqual(21, pair.subject.session.idle_frames.tokens);
}

test "a server cannot send interim responses without end" {
    var pair: Pair = try .client(.{ .idle_frames = .{ .burst = 21, .per_second = 0 } }, "GET");
    defer pair.deinit();
    for (0..20) |_| try pair.wire.head(1, &.{.{ .name = ":status", .value = "103" }}, false);
    try pair.run();
    try testing.expect(!pair.subject.session.hasFailed());
    try pair.wire.head(1, &.{.{ .name = ":status", .value = "103" }}, false);
    try pair.run();
    try testing.expect(std.mem.endsWith(u8, pair.subject.log.items, "GOAWAY0=enhance_your_calm"));
}

test "a PING is answered with its own payload and an answer is not" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    try pair.wire.add(.ping, frame.flag.ack, 0, "abcdefgh");
    try pair.expect("");
    try pair.wire.add(.ping, 0, 0, "12345678");
    try pair.subject.feed(pair.wire.bytes.items);
    const reply = try pair.subject.session.output(&pair.subject.bodies);
    try testing.expectEqualStrings("\x00\x00\x08\x06\x01\x00\x00\x00\x0012345678", reply);
}

test "a session lives until its last reference is released" {
    const session: *Session = try .create(testing.allocator, .server, .{});
    session.retain();
    session.release();
    try testing.expect((try session.output(@as(*Bodies, undefined))).len > 0);
    session.release();
}

test "a peer that sends without reading reaches the control frame limit" {
    var pair: Pair = try .server(.{ .control_frames_max = 100 });
    defer pair.deinit();
    for (0..100) |_| try pair.wire.add(.ping, 0, 0, "12345678");
    try pair.subject.feed(pair.wire.bytes.items);
    try testing.expectError(error.OutputFlood, pair.subject.feed(pair.wire.bytes.items[0 .. frame.header_len + 8]));
}

test "a control frame that could not be queued ends the connection later" {
    var pair: Pair = try .server(.{ .control_frames_max = 100 });
    defer pair.deinit();
    const session = pair.subject.session;
    try pair.wire.head(1, &get, true);
    try pair.run();
    for (0..100) |_| try pair.wire.add(.ping, 0, 0, "12345678");
    try pair.subject.feed(pair.wire.bytes.items);
    // A caller may be unable to report this, and the queue may drain.
    try testing.expectError(error.OutputFlood, session.reset(1, .cancel));
    session.sent(100 * (frame.header_len + 8));
    try testing.expectError(error.OutputFlood, session.output(&pair.subject.bodies));
    try testing.expectError(error.OutputFlood, pair.subject.feed(""));
}

test "settings frames are limited in entries and unknown ones ignored" {
    var many: [33]frame.SettingValue = @splat(.{ .id = @fromBackingInt(0x4a4a), .value = 7 });
    for ([_]usize{ 32, 33 }, [_][]const u8{ "SETTINGS/ack", "GOAWAY0=enhance_your_calm" }) |count, expected| {
        var pair: Pair = try .server(.{});
        defer pair.deinit();
        try pair.wire.settings(many[0..count]);
        try pair.expect(expected);
    }
}

test "received data is limited by both windows, whose size changes on acknowledgement" {
    const Limit = struct { []const u8, usize, bool, bool };
    // Payload, the octet count that fits, padded, acknowledged.
    for ([_]Limit{
        .{ "stream", 1000, false, true },
        .{ "stream with padding", 1000, true, true },
        .{ "before the acknowledgement", 65535, false, false },
    }) |case| for ([_]usize{ 0, 1 }) |over| {
        errdefer std.debug.print("case: {s}+{d}\n", .{ case[0], over });
        var wire: Wire = try .init();
        defer wire.deinit();
        var subject: Subject = try .init(.server, .{
            .auto_credit = false,
            .settings = &.{.{ .id = .initial_window_size, .value = 1000 }},
        });
        defer subject.deinit();
        try wire.raw(frame.client_preface);
        try wire.settings(&.{});
        if (case[3]) try wire.add(.settings, frame.flag.ack, 0, "");
        try wire.head(1, &post, false);
        try subject.feed(wire.bytes.items);
        wire.bytes.clearRetainingCapacity();
        var left = case[1] + over;
        // Also a pad length, of which 100 octets are zero.
        const zeros: [16384]u8 = @splat(0);
        var padded: [16384]u8 = @splat(0);
        padded[0] = 100;
        while (left > 0) {
            const len = @min(left, zeros.len);
            left -= len;
            try wire.add(.data, if (case[2]) frame.flag.padded else 0, 1, if (case[2]) padded[0..len] else zeros[0..len]);
        }
        try subject.drain();
        subject.log.clearRetainingCapacity();
        try subject.feed(wire.bytes.items);
        subject.log.clearRetainingCapacity();
        try subject.drain();
        try subject.expect(if (over == 1) "GOAWAY1=flow_control_error" else "");
        if (case[3] or over == 1) continue;
        // The window shrinks below what is already used and recovers by credit.
        wire.bytes.clearRetainingCapacity();
        try wire.add(.settings, frame.flag.ack, 0, "");
        try subject.feed(wire.bytes.items);
        try subject.expect("acked");
        subject.log_window_updates = true;
        try subject.session.consume(1, 65535);
        try subject.drain();
        try subject.expect("WINDOW0+65535 WINDOW1+65535");
    };
}

test "an acknowledged window applies to streams that are already open" {
    var wire: Wire = try .init();
    defer wire.deinit();
    var subject: Subject = try .init(.server, .{ .settings = &.{.{ .id = .initial_window_size, .value = 100 }} });
    defer subject.deinit();
    try wire.raw(frame.client_preface);
    try wire.settings(&.{});
    try wire.head(1, &post, false);
    try wire.add(.settings, frame.flag.ack, 0, "");
    try wire.add(.data, 0, 1, &@as([101]u8, @splat('x')));
    try subject.feed(wire.bytes.items);
    try subject.drain();
    try subject.expect("head1 request1 acked SETTINGS SETTINGS/ack GOAWAY1=flow_control_error");
}

test "bodies stop at a connection error" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    pair.subject.answer = .body;
    pair.subject.bodies.left[1] = 100_000;
    try pair.wire.head(1, &get, true);
    try pair.wire.add(.ping, 0, 1, "12345678");
    try pair.expect("head1 request1/end HEADERS1 GOAWAY1=protocol_error");
    try testing.expectEqual(0, pair.subject.bodies.reads);
    try testing.expect(pair.subject.session.isFinished());
}

test "credit returns in halves, and only as the application releases it" {
    var pair: Pair = try .server(.{ .auto_credit = false, .settings = &.{.{ .id = .initial_window_size, .value = 1000 }} });
    defer pair.deinit();
    const session = pair.subject.session;
    pair.subject.log_window_updates = true;
    try pair.wire.head(1, &post, false);
    try pair.wire.add(.data, 0, 1, &@as([1000]u8, @splat('x')));
    try pair.expect("head1 request1 data1:1000");
    try session.consumeStream(1, 499);
    try pair.expect("");
    try session.consumeStream(1, 1);
    try pair.expect("WINDOW1+500");
    // More than was received gives nothing extra.
    try session.consumeStream(1, 100_000);
    try pair.expect("WINDOW1+500");
    try testing.expectEqual(64535, session.connectionReceiveWindow());
    try session.consumeConnection(1000);
    try pair.expect("");

    // Automatic credit covers both windows and padding.
    var automatic: Pair = try .server(.{});
    defer automatic.deinit();
    automatic.subject.log_window_updates = true;
    try automatic.wire.head(1, &post, false);
    for (0..2) |_| try automatic.wire.add(.data, frame.flag.padded, 1, "\xff" ++ @as([16383]u8, @splat(0)));
    try automatic.expect("head1 request1 data1:16128 data1:16128 WINDOW0+32768 WINDOW1+32768");
}

test "bodies wait for both windows and use no memory meanwhile" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    const session = pair.subject.session;
    pair.subject.answer = .body;
    pair.subject.bodies.left[1] = 100_000;
    pair.subject.bodies.left[3] = 100_000;
    try pair.wire.settings(&.{.{ .id = .initial_window_size, .value = 0 }});
    try pair.wire.head(1, &get, true);
    try pair.wire.head(3, &get, true);
    try pair.expect("head1 request1/end head3 request3/end SETTINGS/ack HEADERS1 HEADERS3");
    try testing.expect(!session.wantsWrite());
    try testing.expectEqual(0, pair.subject.bodies.reads);
    const queue_len = session.queue.len;
    try pair.wire.word(.window_update, 3, 5);
    try pair.expect("DATA3:5");
    // A settings change adjusts open streams, also below zero.
    try pair.wire.settings(&.{.{ .id = .initial_window_size, .value = 10 }});
    try pair.expect("SETTINGS/ack DATA1:10 DATA3:10");
    try pair.wire.settings(&.{.{ .id = .initial_window_size, .value = 0 }});
    try pair.wire.word(.window_update, 1, 10);
    try pair.expect("SETTINGS/ack");
    try testing.expectEqual(0, session.streamSendWindow(1).?);
    try pair.wire.word(.window_update, 1, 1);
    try pair.expect("DATA1:1");
    // Then the connection window is what is left of 65535.
    try pair.wire.word(.window_update, 1, 80_000);
    try pair.expect("DATA1:16384 DATA1:16384 DATA1:16384 DATA1:16357");
    try testing.expect(!session.wantsWrite());
    try testing.expectEqual(queue_len, session.queue.len);
    try pair.wire.word(.window_update, 0, 1);
    try pair.expect("DATA1:1");
}

test "a blocked source is asked again only when resumed" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    pair.subject.answer = .body;
    pair.subject.bodies.end = .never;
    try pair.wire.head(1, &get, true);
    try pair.expect("head1 request1/end HEADERS1");
    try pair.expect("");
    try testing.expectEqual(1, pair.subject.bodies.reads);
    pair.subject.bodies.left[1] = 3;
    pair.subject.bodies.end = .stream;
    pair.subject.session.resumeBody(1);
    try pair.expect("DATA1:3/end sent1 closed1=no_error");
}

test "a body that fails resets its stream and no other" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    const Source = struct {
        pub fn read(_: @This(), id: h2.StreamId, out: []u8) h2.Read {
            if (id == 1) return .failed;
            out[0] = 'x';
            return .{ .data = .{ .len = 1, .end = .stream } };
        }
    };
    pair.subject.answer = .body;
    try pair.wire.head(1, &get, true);
    try pair.wire.head(3, &get, true);
    try pair.subject.feed(pair.wire.bytes.items);
    var total: usize = 0;
    while (true) {
        const bytes = try pair.subject.session.output(Source{});
        if (bytes.len == 0) break;
        total += bytes.len;
        pair.subject.session.sent(bytes.len);
    }
    try testing.expect(total > 0);
    while (pair.subject.session.takeEvent()) |event| try pair.subject.note(event);
    try pair.subject.expect("head1 request1/end head3 request3/end closed1=internal_error sent3 closed3=no_error");
}

test "a source may reset its own stream and flush the session" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    const Source = struct {
        session: *Session,
        trailers: bool,
        nested: *usize,
        pub fn read(source: @This(), id: h2.StreamId, out: []u8) h2.Read {
            out[0] = 'x';
            if (source.trailers) {
                source.session.sendTrailers(id, &.{.{ .name = "x", .value = "y" }}) catch unreachable;
            } else source.session.reset(id, .cancel) catch unreachable;
            source.nested.* = (source.session.output(source) catch unreachable).len;
            return .{ .data = .{ .len = 1, .end = if (source.trailers) .body else .more } };
        }
    };
    pair.subject.answer = .body;
    for ([_]bool{ false, true }, [_]u31{ 1, 3 }) |trailers, id| {
        try pair.wire.head(id, &get, true);
        try pair.subject.feed(pair.wire.bytes.items);
        pair.wire.bytes.clearRetainingCapacity();
        const session = pair.subject.session;
        var nested: usize = 1000;
        const source: Source = .{ .session = session, .trailers = trailers, .nested = &nested };
        session.sent((try session.output(source)).len);
        const next = try session.output(source);
        try testing.expectEqual(0, nested);
        try testing.expectEqual(@as(u8, if (trailers) 0 else 3), next[3]);
        session.sent(next.len);
        try testing.expectEqual(trailers, session.wantsWrite());
        if (trailers) {
            const last = try session.output(source);
            try testing.expectEqual(1, last[3]);
            session.sent(last.len);
        }
        while (session.takeEvent()) |event| try pair.subject.note(event);
        try pair.subject.expect(if (trailers) "head3 request3/end sent3 closed3=no_error" else "head1 request1/end closed1=cancel");
    }
}

test "urgent responses go first and incremental ones take turns" {
    for ([_]struct { [3]?[]const u8, []const u8 }{
        .{ .{ null, null, null }, "DATA1:10 DATA1:10/end DATA3:10 DATA3:10/end DATA5:10 DATA5:10/end" },
        .{ .{ "u=5", null, "u=0, i=?0;x" }, "DATA5:10 DATA5:10/end DATA3:10 DATA3:10/end DATA1:10 DATA1:10/end" },
        .{ .{ "i", "i=?1", "u=3 , i" }, "DATA1:10 DATA3:10 DATA5:10 DATA1:10/end DATA3:10/end DATA5:10/end" },
        .{ .{ "u=9", "u=1,,", "u=2" }, "DATA5:10 DATA5:10/end DATA1:10 DATA1:10/end DATA3:10 DATA3:10/end" },
    }) |case| {
        var pair: Pair = try .server(.{});
        defer pair.deinit();
        pair.subject.answer = .body;
        pair.subject.bodies.chunk_max = 10;
        for (case[0], [_]u31{ 1, 3, 5 }) |priority, id| {
            pair.subject.bodies.left[id] = 20;
            if (priority) |value| {
                try pair.wire.head(id, &(get ++ .{Field{ .name = "priority", .value = value }}), true);
            } else try pair.wire.head(id, &get, true);
        }
        try pair.run();
        const log = pair.subject.log.items;
        const start = std.mem.indexOf(u8, log, "DATA").?;
        try testing.expectEqualStrings(case[1], log[start..std.mem.indexOf(u8, log, " sent").?]);
    }
}

test "large field sections are split at the peer's frame size" {
    const long: [60_000]u8 = @splat('v');
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    pair.subject.log_fields = true;
    try pair.wire.head(1, &get, true);
    try pair.run();
    pair.subject.log.clearRetainingCapacity();
    // Octets that Huffman coding does not shorten.
    var value = long;
    for (&value, 0..) |*byte, index| byte.* = 0x80 | @as(u8, @truncate(index));
    try pair.subject.session.respond(1, &.{ ok[0], .{ .name = "x", .value = &value } }, .none);
    try pair.expect("HEADERS1/end :status=3 CONTINUATION1 CONTINUATION1 CONTINUATION1 x=60000 sent1 closed1=no_error");
    // The memory of the burst is returned.
    try testing.expectEqual(8192, pair.subject.session.queue.len);

    try pair.wire.settings(&.{.{ .id = .max_frame_size, .value = 100_000 }});
    try pair.wire.head(3, &get, true);
    try pair.run();
    pair.subject.log.clearRetainingCapacity();
    try pair.subject.session.respond(3, &.{ ok[0], .{ .name = "x", .value = &value } }, .none);
    try pair.expect("HEADERS3/end :status=3 x=60000 sent3 closed3=no_error");
}

test "output is bounded and unusable fields are refused before anything is queued" {
    var pair: Pair = try .server(.{ .output_bytes_max = 10_000 });
    defer pair.deinit();
    const session = pair.subject.session;
    try pair.wire.head(1, &get, true);
    try pair.expect("head1 request1/end");
    const long: [11_000]u8 = @splat('v');
    try testing.expectError(error.OutputFull, session.respond(1, &.{ ok[0], .{ .name = "x", .value = &long } }, .none));
    for ([_]Field{ .{ .name = "x", .value = "a\r\nb: c" }, .{ .name = "X", .value = "" }, .{ .name = "", .value = "" }, .{ .name = ":", .value = "" } }) |field| {
        try testing.expectError(error.InvalidField, session.respond(1, &.{ ok[0], field }, .none));
    }
    try testing.expectError(error.InvalidStream, session.respond(3, &ok, .none));
    try testing.expectError(error.InvalidStream, session.sendTrailers(1, &.{}));
    pair.subject.log_fields = true;
    try session.respondInterim(1, &.{.{ .name = ":status", .value = "103" }});
    try session.respond(1, &.{ ok[0], .{ .name = "x", .value = " a\t" } }, .none);
    try testing.expectError(error.InvalidStream, session.respond(1, &ok, .none));
    try testing.expectError(error.InvalidStream, session.respondInterim(1, &ok));
    try pair.expect("HEADERS1 :status=3 HEADERS1/end :status=3 x=1 sent1 closed1=no_error");
}

test "a graceful shutdown finishes open streams and ignores later ones" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    const session = pair.subject.session;
    try pair.wire.head(1, &post, false);
    try pair.expect("head1 request1");
    try session.goAway(1, .no_error);
    try pair.wire.head(3, &(get ++ .{Field{ .name = "x", .value = "y" }}), true);
    try pair.wire.add(.data, frame.flag.end_stream, 1, "x");
    try pair.expect("data1:1 end1 GOAWAY1=no_error");
    try testing.expect(!session.isFinished());
    try session.respond(1, &ok, .none);
    // An error later must not raise the announced limit.
    try pair.wire.add(.ping, 0, 1, "12345678");
    try pair.expect("HEADERS1/end GOAWAY1=protocol_error sent1 closed1=no_error");
    try testing.expect(session.isFinished());
}

test "closing may happen in either order and is reported once" {
    var pair: Pair = try .server(.{});
    defer pair.deinit();
    const session = pair.subject.session;
    // Response first, then the rest of the request.
    try pair.wire.head(1, &post, false);
    try pair.run();
    try session.respond(1, &ok, .none);
    try pair.expect("head1 request1 HEADERS1/end sent1");
    try pair.wire.add(.data, frame.flag.end_stream, 1, "x");
    try pair.expect("data1:1 end1 closed1=no_error");
    // A reset by the peer after our END_STREAM.
    try pair.wire.head(3, &post, false);
    try pair.run();
    try session.respond(3, &ok, .none);
    try pair.expect("head3 request3 HEADERS3/end sent3");
    try pair.wire.word(.rst_stream, 3, 0);
    try pair.expect("reset3=no_error closed3=no_error/peer");
    // Our reset after our END_STREAM.
    try pair.wire.head(5, &post, false);
    try pair.run();
    try session.respond(5, &ok, .none);
    try pair.expect("head5 request5 HEADERS5/end sent5");
    try session.reset(5, .no_error);
    try session.reset(5, .cancel);
    try pair.expect("RST5=no_error closed5=no_error");
    // Both sides reset at once.
    try pair.wire.head(7, &post, false);
    try pair.run();
    try session.reset(7, .cancel);
    try pair.wire.word(.rst_stream, 7, 8);
    try pair.expect("head7 request7 closed7=cancel/peer RST7=cancel");
    // Reset while the response head is still queued.
    try pair.wire.head(9, &get, true);
    try pair.run();
    try session.respond(9, &ok, .none);
    try session.reset(9, .cancel);
    try pair.expect("head9 request9/end HEADERS9/end RST9=cancel closed9=cancel");
    try testing.expectEqual(0, session.streams_open);
    try testing.expectEqual(0, session.streams_ending);
}

test "nothing more of a field section is reported once its stream is reset or gone" {
    for ([_]bool{ false, true }) |gone| {
        var pair: Pair = try .server(.{});
        defer pair.deinit();
        pair.subject.log_fields = true;
        var buffer: [256]u8 = undefined;
        const block = try pair.wire.block(&(get ++ [_]Field{.{ .name = "Bad", .value = "1" }}), &buffer);
        try pair.wire.add(.headers, frame.flag.end_stream, 1, block);
        try pair.subject.feed(pair.wire.bytes.items);
        pair.wire.bytes.clearRetainingCapacity();
        const before = "head1 :method:3 :scheme:5 :authority:11 :path:1";
        const closing = "RST1=protocol_error closed1=protocol_error";
        if (gone) try pair.expect(before ++ " " ++ closing) else try pair.subject.expect(before);
        const rest = try pair.wire.block(&.{.{ .name = "good", .value = "2" }}, &buffer);
        try pair.wire.add(.continuation, frame.flag.end_headers, 1, rest);
        try pair.expect(if (gone) "" else closing);
        // The section still updated the tables.
        try pair.wire.head(3, &(get ++ [_]Field{.{ .name = "good", .value = "2" }}), true);
        try pair.expect("head3 :method:3 :scheme:5 :authority:11 :path:1 good:1 request3/end");
    }
}

test "resetting a stream in the middle of its DATA frame drops the rest" {
    var pair: Pair = try .server(.{ .auto_credit = false });
    defer pair.deinit();
    const session = pair.subject.session;
    try pair.wire.head(1, &post, false);
    try pair.wire.add(.data, frame.flag.end_stream, 1, &@as([1000]u8, @splat('x')));
    const cut = pair.wire.bytes.items.len - 400;
    try pair.subject.feed(pair.wire.bytes.items[0..cut]);
    try pair.subject.expect("head1 request1 data1:600");
    try session.reset(1, .cancel);
    try pair.subject.drain();
    try pair.subject.expect("RST1=cancel closed1=cancel");
    try pair.subject.feed(pair.wire.bytes.items[cut..]);
    try pair.subject.expect("");
    // The 400 octets that nobody saw were credited; 600 are the application's.
    try testing.expectEqual(400, session.receive_window.released);
}

test "a client reads interim, final and trailer sections" {
    var pair: Pair = try .client(.{}, "GET");
    defer pair.deinit();
    pair.subject.log_fields = true;
    try pair.wire.head(1, &.{.{ .name = ":status", .value = "103" }}, false);
    try pair.wire.head(1, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "2" } }, false);
    try pair.wire.add(.data, 0, 1, "ab");
    try pair.wire.head(1, &.{.{ .name = "x", .value = "y" }}, true);
    try pair.expect("head1 :status:3 interim1 head1 :status:3 content-length:1 response1 data1:2 head1 x:1 trailers1/end closed1=no_error");
}

test "a client refuses responses that break a rule" {
    const Reply = struct { []const u8, []const u8, []const Field, []const u8 };
    const cases = [_]Reply{
        .{ "GET", "no status", &.{.{ .name = "x", .value = "y" }}, "head1 RST1=protocol_error closed1=protocol_error" },
        .{ "GET", "bad field", &.{ ok[0], .{ .name = "x", .value = "a\nb" } }, "head1 RST1=protocol_error closed1=protocol_error" },
        .{ "GET", "101", &.{.{ .name = ":status", .value = "101" }}, "head1 RST1=protocol_error closed1=protocol_error" },
        .{ "HEAD", "length without body", &.{ ok[0], .{ .name = "content-length", .value = "5" } }, "head1 response1/end closed1=no_error" },
        .{ "GET", "length without body", &.{ ok[0], .{ .name = "content-length", .value = "5" } }, "head1 RST1=protocol_error closed1=protocol_error" },
        .{ "GET", "304 with length", &.{ .{ .name = ":status", .value = "304" }, .{ .name = "content-length", .value = "5" } }, "head1 response1/end closed1=no_error" },
        .{ "GET", "interim that ends", &.{.{ .name = ":status", .value = "100" }}, "head1 RST1=protocol_error closed1=protocol_error" },
    };
    for (cases) |case| {
        errdefer std.debug.print("case: {s} {s}\n", .{ case[0], case[1] });
        var pair: Pair = try .client(.{}, case[0]);
        defer pair.deinit();
        try pair.wire.head(1, case[2], true);
        try pair.expect(case[3]);
    }
    // DATA before the head, and a body where none may be.
    var early: Pair = try .client(.{}, "GET");
    defer early.deinit();
    try early.wire.add(.data, 0, 1, "x");
    try early.expect("RST1=protocol_error closed1=protocol_error");
    var head: Pair = try .client(.{}, "HEAD");
    defer head.deinit();
    try head.wire.head(1, &ok, false);
    try head.wire.add(.data, 0, 1, "x");
    try head.expect("head1 response1 RST1=protocol_error closed1=protocol_error");
}

test "a client can be told to drop invalid fields" {
    const bad: Field = .{ .name = "x", .value = "a\x01" };
    var pair: Pair = try .client(.{ .drop_invalid_fields = true }, "GET");
    defer pair.deinit();
    pair.subject.log_fields = true;
    try pair.wire.head(1, &.{ .{ .name = ":status", .value = "103" }, bad }, false);
    try pair.wire.head(1, &.{ ok[0], bad, .{ .name = "a b", .value = "" }, .{ .name = "y", .value = "z" } }, false);
    try pair.wire.head(1, &.{ bad, .{ .name = "sum", .value = "7" } }, true);
    try pair.expect("head1 :status:3 interim1 head1 :status:3 y:1 response1 head1 sum:1 trailers1/end closed1=no_error");
    for ([_]Field{ .{ .name = "X", .value = "a" }, .{ .name = "upgrade", .value = "h2c" }, ok[0] }) |field| {
        var other: Pair = try .client(.{ .drop_invalid_fields = true }, "GET");
        defer other.deinit();
        try other.wire.head(1, &.{ ok[0], bad, field }, true);
        try other.expect("head1 RST1=protocol_error closed1=protocol_error");
    }
}

test "a server cannot push or open streams" {
    for ([_]frame.Type{ .push_promise, .headers, .settings }) |kind| {
        var pair: Pair = try .client(.{ .settings = &.{.{ .id = .enable_push, .value = 0 }} }, "GET");
        defer pair.deinit();
        switch (kind) {
            .push_promise => try pair.wire.add(.push_promise, frame.flag.end_headers, 1, "\x00\x00\x00\x02\x82"),
            .headers => try pair.wire.head(2, &ok, true),
            else => try pair.wire.settings(&.{.{ .id = .enable_push, .value = 1 }}),
        }
        try pair.expect("GOAWAY0=protocol_error");
        try testing.expectEqual(0, pair.subject.session.last_stream - 1);
    }
}

test "a client sends no more streams than allowed and none after GOAWAY" {
    var pair: Pair = try .client(.{ .streams_max = 4 }, "GET");
    defer pair.deinit();
    const session = pair.subject.session;
    try pair.wire.settings(&.{.{ .id = .max_concurrent_streams, .value = 2 }});
    try pair.expect("SETTINGS/ack");
    try testing.expectEqual(3, try session.request(&get, .{}));
    try testing.expectError(error.ConcurrencyLimit, session.request(&get, .{}));
    try pair.wire.settings(&.{.{ .id = .max_concurrent_streams, .value = 100 }});
    try pair.expect("HEADERS3/end SETTINGS/ack sent3");
    try testing.expectError(error.InvalidField, session.request(&.{.{ .name = "B", .value = "" }}, .{}));
    try testing.expectEqual(5, try session.request(&get, .{ .priority = .{ .dependency = 0, .weight = 255 } }));
    try testing.expectEqual(7, try session.request(&get, .{}));
    try testing.expectError(error.ConcurrencyLimit, session.request(&get, .{}));
    try pair.expect("HEADERS5/end/priority HEADERS7/end sent5 sent7");
    // Streams above the last one processed may be sent again elsewhere.
    try pair.wire.add(.goaway, 0, 0, "\x00\x00\x00\x03\x00\x00\x00\x00");
    try pair.wire.head(3, &ok, true);
    try pair.expect("goaway3=no_error closed5=refused_stream/peer closed7=refused_stream/peer head3 response3/end closed3=no_error");
    try testing.expectError(error.ConnectionClosing, session.request(&get, .{}));
    try testing.expect(!session.isFinished());
    try pair.wire.head(1, &ok, true);
    try pair.expect("head1 response1/end closed1=no_error");
    try testing.expect(session.isFinished());
}

test "a larger header table is used once acknowledged" {
    var storage: hpack.TableStorage.Fixed(65536) = .{};
    var pair: Pair = try .client(.{ .settings = &.{ .{ .id = .header_table_size, .value = 65536 }, .{ .id = .enable_push, .value = 0 } } }, "GET");
    defer pair.deinit();
    pair.wire.encoder = .init(storage.storage(), 65536);
    pair.wire.encoder.setPeerLimit(65536);
    const long: [9000]u8 = @splat('v');
    pair.subject.log_fields = true;
    const fields = [_]Field{ ok[0], .{ .name = "x", .value = &long } };
    try pair.wire.head(1, &fields, true);
    try pair.expect("head1 :status:3 x:9000 response1/end closed1=no_error");
    try testing.expectEqual(3, try pair.subject.session.request(&get, .{}));
    try pair.wire.head(3, &fields, true);
    try testing.expect(pair.wire.bytes.items.len < 20);
    try pair.run();
    try testing.expect(std.mem.indexOf(u8, pair.subject.log.items, "x:9000 response3/end") != null);
}

fn exchange(gpa: std.mem.Allocator) !void {
    const server: *Session = try .create(gpa, .server, .{});
    defer server.release();
    const client: *Session = try .create(gpa, .client, .{ .settings = &.{.{ .id = .enable_push, .value = 0 }} });
    defer client.release();
    var bodies: Bodies = .{};
    bodies.left[1] = 200_000;
    const long: [20_000]u8 = @splat('v');
    _ = try client.request(&(post ++ .{Field{ .name = "x", .value = &long }}), .{ .body = .source });
    var received: usize = 0;
    var closed: usize = 0;
    var idle = false;
    while (!idle) {
        idle = true;
        for ([_]*Session{ client, server }, [_]*Session{ server, client }) |from, to| {
            const bytes = try from.output(&bodies);
            if (bytes.len == 0) continue;
            idle = false;
            var rest = bytes;
            while (try to.receive(&rest)) |event| switch (event) {
                .data => |data| received += data.bytes.len,
                .data_end => |end| if (to == server) {
                    bodies.left[1] = 70_000;
                    try server.respond(end.stream, &ok, .source);
                },
                .closed => closed += 1,
                else => {},
            };
            from.sent(bytes.len);
            while (from.takeEvent()) |event| if (event == .closed) {
                closed += 1;
            };
        }
    }
    try testing.expectEqual(270_000, received);
    try testing.expectEqual(2, closed);
}

test "two sessions complete an exchange and survive every allocation failure" {
    try exchange(testing.allocator);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
        const result = exchange(failing.allocator());
        try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) return result;
        // The session does without a smaller buffer.
        result catch |err| try testing.expectEqual(error.OutOfMemory, err);
    }
}

test "random and mutated frames keep every bound" {
    var prng = std.Random.DefaultPrng.init(0x9113);
    const random = prng.random();
    for (0..600) |round| {
        errdefer std.debug.print("round: {d}\n", .{round});
        var wire: Wire = try .init();
        defer wire.deinit();
        const role: h2.Role = if (round % 3 == 0) .client else .server;
        var subject: Subject = try .init(role, .{
            .streams_max = 4,
            .auto_credit = random.boolean(),
            .output_bytes_max = 32 * 1024,
            .settings = &.{ .{ .id = .enable_push, .value = 0 }, .{ .id = .initial_window_size, .value = 1000 } },
        });
        defer subject.deinit();
        subject.answer = random.enumValue(@FieldType(Subject, "answer"));
        for (&subject.bodies.left) |*left| left.* = random.uintLessThan(usize, 3000);
        if (role == .server) try wire.raw(frame.client_preface);
        try wire.settings(&.{});
        for (0..40) |_| {
            const id = random.uintLessThan(u31, 12);
            const flags = random.int(u8);
            var payload: [300]u8 = undefined;
            random.bytes(&payload);
            const len = random.uintAtMost(usize, payload.len);
            switch (random.uintLessThan(u8, 12)) {
                0, 1, 2 => try wire.head(id | 1, if (role == .server) &post else &ok, random.boolean()),
                3, 4 => try wire.add(.data, flags & 9, id | 1, payload[0..len]),
                5 => try wire.word(.window_update, id, random.uintAtMost(u32, 5000)),
                6 => try wire.word(.rst_stream, id | 1, random.uintLessThan(u32, 14)),
                7 => try wire.settings(&.{.{ .id = .initial_window_size, .value = random.uintLessThan(u32, 3000) }}),
                8 => try wire.add(.settings, flags & 1, 0, ""),
                9 => try wire.add(.headers, flags, id | 1, payload[0..len]),
                10 => try wire.add(@fromBackingInt(random.uintLessThan(u8, 12)), flags, id, payload[0..len]),
                else => if (role == .client) {
                    _ = subject.session.request(&get, .{ .body = if (random.boolean()) .source else .none }) catch {};
                },
            }
            if (wire.bytes.items.len > 0 and random.uintLessThan(u8, 30) == 0) wire.bytes.items[random.uintLessThan(usize, wire.bytes.items.len)] = random.int(u8);
            var rest: []const u8 = wire.bytes.items;
            const session = subject.session;
            var failed = false;
            while (session.receive(&rest) catch blk: {
                failed = true;
                break :blk null;
            }) |event| {
                subject.note(event) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => {},
                };
                if (random.uintLessThan(u8, 10) == 0) session.reset(id | 1, .cancel) catch {};
                if (event == .data and random.boolean()) session.consume(event.data.stream, event.data.bytes.len) catch {};
            }
            wire.bytes.clearRetainingCapacity();
            subject.log.clearRetainingCapacity();
            if (failed) break;
            try testing.expect(session.queue_end - session.queue_start <= 32 * 1024);
            var open: u32 = 0;
            var ending: u32 = 0;
            for (session.streams) |*stream| {
                if (stream.id == 0) continue;
                open += 1;
                if (stream.end_offset != null or stream.close != null) ending += 1;
                try testing.expect(stream.receive.used <= 65535 and stream.receive.released <= stream.receive.used);
            }
            try testing.expectEqual(open, session.streams_open);
            try testing.expectEqual(ending, session.streams_ending);
            if (random.boolean()) for (0..random.uintLessThan(usize, 30)) |_| {
                const bytes = session.output(&subject.bodies) catch break;
                session.sent(random.uintAtMost(usize, bytes.len));
                while (session.takeEvent()) |_| {}
            };
        }
    }
}
