//! OTLP/HTTP protobuf. Fields follow opentelemetry-proto trace/v1, metrics/v1
//! and collector/{trace,metrics}/v1. No generated code or heap allocation.
const std = @import("std");
const SpanRecord = @import("root.zig").SpanRecord;

pub const Point = struct {
    name: [128]u8 = undefined,
    len: u8,
    time_ns: u64,
    value: union(enum) {
        gauge: i64,
        counter: struct { start_ns: u64, total: u64 },
    },

    pub fn gauge(name: []const u8, time_ns: u64, value: i64) !Point {
        return init(name, time_ns, .{ .gauge = value });
    }

    pub fn counter(name: []const u8, start_ns: u64, time_ns: u64, total: u64) !Point {
        return init(name, time_ns, .{ .counter = .{ .start_ns = start_ns, .total = total } });
    }

    fn init(name: []const u8, time_ns: u64, value: @FieldType(Point, "value")) !Point {
        if (name.len > 128) return error.InvalidPoint;
        var p = Point{ .len = @intCast(name.len), .time_ns = time_ns, .value = value };
        @memcpy(p.name[0..name.len], name);
        if (!p.valid()) return error.InvalidPoint;
        return p;
    }

    pub fn valid(p: *const Point) bool {
        if (p.time_ns == 0 or p.len == 0 or p.len > p.name.len or !std.ascii.isAlphabetic(p.name[0])) return false;
        for (p.name[0..p.len]) |c| {
            if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "_./-", c) == null) return false;
        }
        return switch (p.value) {
            .counter => |v| v.total <= std.math.maxInt(i64) and v.start_ns > 0 and v.start_ns <= p.time_ns,
            .gauge => true,
        };
    }
};

// Write submessages backwards so each prefix needs only its final encoded size.
const Writer = struct {
    out: []u8,
    pos: usize,
    const Error = error{NoSpaceLeft};

    fn reserve(w: *Writer, n: usize) Error![]u8 {
        if (w.pos < n) return error.NoSpaceLeft;
        w.pos -= n;
        return w.out[w.pos..][0..n];
    }

    fn integer(w: *Writer, value: u64) Error!void {
        var buf: [10]u8 = undefined;
        var n: usize = 0;
        var v = value;
        while (v >= 128) : (v >>= 7) {
            buf[n] = @as(u8, @truncate(v)) | 128;
            n += 1;
        }
        buf[n] = @intCast(v);
        @memcpy(try w.reserve(n + 1), buf[0 .. n + 1]);
    }

    fn fixed(w: *Writer, field: u8, value: u64) Error!void {
        std.mem.writeInt(u64, (try w.reserve(8))[0..8], value, .little);
        try w.integer(field * 8 + 1);
    }

    fn wrap(w: *Writer, field: u8, end: usize) Error!void {
        try w.integer(end - w.pos);
        try w.integer(field * 8 + 2);
    }

    fn bytes(w: *Writer, field: u8, s: []const u8) Error!void {
        const end = w.pos;
        @memcpy(try w.reserve(s.len), s);
        try w.wrap(field, end);
    }

    fn finish(w: *Writer, service: []const u8) Error![]u8 {
        try w.wrap(2, w.out.len); // scope
        const end = w.pos;
        try w.bytes(1, service);
        try w.wrap(2, end); // AnyValue
        try w.bytes(1, "service.name");
        try w.wrap(1, end); // KeyValue
        try w.wrap(1, end); // Resource
        try w.wrap(1, w.out.len);
        return w.out[w.pos..];
    }
};

pub fn traces(service: []const u8, records: []const SpanRecord, out: []u8) error{NoSpaceLeft}![]u8 {
    var w = Writer{ .out = out, .pos = out.len };
    var i = records.len;
    while (i != 0) {
        i -= 1;
        const r = &records[i];
        const end = w.pos;
        try w.integer(r.status_code);
        try w.integer(3 * 8);
        try w.wrap(2, end);
        try w.bytes(1, "http.response.status_code");
        try w.wrap(9, end);
        const start: u64 = @intCast(@max(0, r.start_ns));
        try w.fixed(8, start +| r.duration_ns);
        try w.fixed(7, start);
        try w.bytes(5, r.name.slice());
        if (r.parent_span_id) |parent| try w.bytes(4, &parent);
        try w.bytes(2, &r.span_id);
        try w.bytes(1, &r.trace_id);
        try w.wrap(2, end);
    }
    return w.finish(service);
}

pub fn metrics(service: []const u8, points: []const Point, out: []u8) error{ NoSpaceLeft, InvalidPoint }![]u8 {
    var w = Writer{ .out = out, .pos = out.len };
    var i = points.len;
    while (i != 0) {
        i -= 1;
        const p = &points[i];
        if (!p.valid()) return error.InvalidPoint;
        const end = w.pos;
        if (p.value == .counter) {
            try w.integer(1);
            try w.integer(3 * 8); // monotonic
            try w.integer(2);
            try w.integer(2 * 8); // cumulative
        }
        const point_end = w.pos;
        switch (p.value) {
            .gauge => |g| try w.fixed(6, @bitCast(g)),
            .counter => |c| try w.fixed(6, c.total),
        }
        try w.fixed(3, p.time_ns);
        if (p.value == .counter) try w.fixed(2, p.value.counter.start_ns);
        try w.wrap(1, point_end);
        try w.wrap(if (p.value == .counter) 7 else 5, end);
        try w.bytes(1, p.name[0..p.len]);
        try w.wrap(2, end);
    }
    return w.finish(service);
}

const Reader = struct {
    rest: []const u8,
    const Error = error{MalformedResponse};

    fn take(r: *Reader, n: u64) Error![]const u8 {
        if (n > r.rest.len) return error.MalformedResponse;
        const buf = r.rest[0..@intCast(n)];
        r.rest = r.rest[buf.len..];
        return buf;
    }

    fn integer(r: *Reader) Error!u64 {
        var value: u64 = 0;
        for (0..10) |i| {
            const b = (try r.take(1))[0];
            if (i == 9 and b > 1) return error.MalformedResponse;
            value |= @as(u64, b & 127) << @intCast(7 * i);
            if (b < 128) return value;
        }
        return error.MalformedResponse;
    }

    fn skip(r: *Reader, tag: u64) Error!void {
        if (tag < 8 or tag > std.math.maxInt(u32)) return error.MalformedResponse;
        switch (tag & 7) {
            0 => _ = try r.integer(),
            1 => _ = try r.take(8),
            2 => _ = try r.take(try r.integer()),
            5 => _ = try r.take(4),
            else => return error.MalformedResponse,
        }
    }
};

pub const Reply = struct { rejected: u32 = 0, warning: bool = false };

// Rejected spans and rejected data points use the same field numbers.
pub fn reply(body: []const u8, sent: u32) !Reply {
    var r = Reader{ .rest = body };
    // Repeated partial_success messages merge. The last value of each scalar wins.
    var count: ?u64 = null;
    var message: ?[]const u8 = null;
    while (r.rest.len != 0) {
        const key = try r.integer();
        if (key >> 3 != 1) {
            try r.skip(key);
            continue;
        }
        if (key != 10) return error.MalformedResponse;
        var sub = Reader{ .rest = try r.take(try r.integer()) };
        while (sub.rest.len != 0) {
            const field = try sub.integer();
            switch (field >> 3) {
                1 => {
                    if (field != 8) return error.MalformedResponse;
                    count = try sub.integer();
                },
                2 => {
                    if (field != 18) return error.MalformedResponse;
                    message = try sub.take(try sub.integer());
                    if (!std.unicode.utf8ValidateSlice(message.?)) return error.MalformedResponse;
                },
                else => try sub.skip(field),
            }
        }
    }
    if ((count orelse 0) > sent) return error.ImpossibleRejectedCount;
    return .{ .rejected = @intCast(count orelse 0), .warning = (count orelse 0) == 0 and message != null and message.?.len != 0 };
}

test "wire bytes match official OpenTelemetry collector v1 protobuf bindings" {
    const t = std.testing;
    const points = [_]Point{ try Point.gauge("depth", 123, -2), try Point.counter("requests", 10, 123, 7) };
    const spans = [_]SpanRecord{.{
        .trace_id = @splat(1),
        .span_id = @splat(2),
        .parent_span_id = @splat(3),
        .name = .init("GET", null),
        .start_ns = 10,
        .duration_ns = 5,
        .status_code = 200,
    }};
    var buf: [256]u8 = undefined;
    // ExportMetricsServiceRequest and ExportTraceServiceRequest.SerializeToString().
    const metrics_hex = "0a690a170a150a0c736572766963652e6e616d6512050a03737663124e121d0a0564657074682a140a12197b0000000000000031feffffffffffffff" ++
        "122d0a0872657175657374733a210a1b110a00000000000000197b0000000000000031070000000000000010021801";
    const trace_hex = "0a7c0a170a150a0c736572766963652e6e616d6512050a037376631261125f0a100101010101010101010101010101010112080202020202020202" ++
        "220803030303030303032a03474554390a00000000000000410f000000000000004a200a19687474702e726573706f6e73652e7374617475735f636f6465120318c801";
    var expected: [256]u8 = undefined;
    try t.expectEqualSlices(u8, try std.fmt.hexToBytes(&expected, metrics_hex), try metrics("svc", &points, &buf));
    try t.expectEqualSlices(u8, try std.fmt.hexToBytes(&expected, trace_hex), try traces("svc", &spans, &buf));
    try t.expectError(error.NoSpaceLeft, metrics("svc", &points, buf[0 .. metrics_hex.len / 2 - 1]));
    try t.expectError(error.NoSpaceLeft, traces("svc", &spans, buf[0 .. trace_hex.len / 2 - 1]));
    try t.expectError(error.InvalidPoint, Point.counter("requests", 11, 10, 7));
}

test "protobuf export reports partial acceptance without retrying malformed replies" {
    const t = std.testing;
    try t.expectEqual(2, (try reply("\x0a\x02\x08\x02", 3)).rejected);
    try t.expect((try reply("\x0a\x03\x12\x01x", 2)).warning);
    try t.expectEqual(0, (try reply("", 1)).rejected);
    try t.expectError(error.ImpossibleRejectedCount, reply("\x0a\x02\x08\x02", 1));
    try t.expectEqual(1, (try reply("\x0a\x00\x0a\x02\x08\x01", 2)).rejected);
    try t.expectEqual(1, (try reply("\x0a\x04\x08\x03\x08\x01\x0a\x00", 2)).rejected);
    try t.expect(!(try reply("\x0a\x03\x12\x01x\x0a\x02\x12\x00", 2)).warning);
    try t.expect((try reply("\x0a\x03\x12\x01x\x0a\x02\x08\x00", 2)).warning);
    try t.expectError(error.ImpossibleRejectedCount, reply("\x0a\x02\x08\x01\x0a\x02\x08\x03", 2));
    for ([_][]const u8{ "\x0a", "\x0a\x01\x08", "\x08\x01", "\x0a\x02\x08\x01\x0a\x01\x08" }) |bad| {
        try t.expectError(error.MalformedResponse, reply(bad, 2));
    }
}
