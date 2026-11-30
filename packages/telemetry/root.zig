//! telemetry: Pure-Zig W3C traceparent parser/formatter, bounded span ring
//! buffer with drop-on-full backpressure, fixed-bucket latency histogram,
//! Prometheus text exposition formatter, and OTLP/HTTP JSON span serializer.

const std = @import("std");
const assert = std.debug.assert;

pub const TraceContext = struct {
    trace_id: [16]u8,
    span_id: [8]u8,
    flags: u8,

    /// Parses W3C traceparent: "00-<32 hex>-<16 hex>-<2 hex>" (55 bytes exact).
    pub fn parseTraceparent(raw: []const u8) ?TraceContext {
        if (raw.len != 55) return null;
        if (raw[0] != '0' or raw[1] != '0') return null;
        if (raw[2] != '-' or raw[35] != '-' or raw[52] != '-') return null;

        var ctx = TraceContext{
            .trace_id = undefined,
            .span_id = undefined,
            .flags = 0,
        };
        _ = std.fmt.hexToBytes(&ctx.trace_id, raw[3..35]) catch return null;
        _ = std.fmt.hexToBytes(&ctx.span_id, raw[36..52]) catch return null;

        var flags_buf: [1]u8 = undefined;
        _ = std.fmt.hexToBytes(&flags_buf, raw[53..55]) catch return null;
        ctx.flags = flags_buf[0];

        // W3C spec: all-zero trace-id or span-id is invalid.
        if (std.mem.allEqual(u8, &ctx.trace_id, 0)) return null;
        if (std.mem.allEqual(u8, &ctx.span_id, 0)) return null;
        return ctx;
    }

    pub fn formatTraceparent(self: *const TraceContext, out: *[55]u8) void {
        const hex = "0123456789abcdef";
        out[0] = '0';
        out[1] = '0';
        out[2] = '-';
        for (self.trace_id, 0..) |b, i| {
            out[3 + i * 2] = hex[b >> 4];
            out[3 + i * 2 + 1] = hex[b & 0x0F];
        }
        out[35] = '-';
        for (self.span_id, 0..) |b, i| {
            out[36 + i * 2] = hex[b >> 4];
            out[36 + i * 2 + 1] = hex[b & 0x0F];
        }
        out[52] = '-';
        out[53] = hex[self.flags >> 4];
        out[54] = hex[self.flags & 0x0F];
    }
};

pub const SpanRecord = struct {
    trace_id: [16]u8,
    span_id: [8]u8,
    start_ns: i64,
    duration_ns: u64,
    status_code: u16,
};

/// Fixed-capacity span ring buffer: drops on full so telemetry never stalls traffic.
pub fn SpanRing(comptime capacity_max: u32) type {
    comptime {
        assert(capacity_max > 0);
        assert(std.math.isPowerOfTwo(capacity_max));
    }

    return struct {
        const Self = @This();
        const mask: u32 = capacity_max - 1;

        items: [capacity_max]SpanRecord = undefined,
        head: u32 = 0,
        tail: u32 = 0,
        dropped: u64 = 0,

        pub fn len(self: *const Self) u32 {
            return self.tail -% self.head;
        }

        pub fn push(self: *Self, rec: SpanRecord) bool {
            if (self.len() >= capacity_max) {
                self.dropped += 1;
                return false;
            }
            self.items[self.tail & mask] = rec;
            self.tail +%= 1;
            return true;
        }

        pub fn pop(self: *Self) ?SpanRecord {
            if (self.head == self.tail) return null;
            const rec = self.items[self.head & mask];
            self.head +%= 1;
            return rec;
        }
    };
}

/// Fixed-bucket logarithmic latency histogram (zero heap allocation).
pub const LatencyHistogram = struct {
    pub const bucket_bounds_ns = [_]u64{
        100_000, // 0.1 ms
        500_000, // 0.5 ms
        1_000_000, // 1 ms
        5_000_000, // 5 ms
        10_000_000, // 10 ms
        25_000_000, // 25 ms
        50_000_000, // 50 ms
        100_000_000, // 100 ms
        250_000_000, // 250 ms
        500_000_000, // 500 ms
        1_000_000_000, // 1 s
        5_000_000_000, // 5 s
    };

    pub const bucket_labels = [_][]const u8{
        "0.0001", "0.0005", "0.001", "0.005", "0.01", "0.025",
        "0.05",   "0.1",    "0.25",  "0.5",   "1",    "5",
    };

    counts: [bucket_bounds_ns.len + 1]u64 = @splat(0),
    total_count: u64 = 0,
    sum_ns: u64 = 0,

    pub fn record(self: *LatencyHistogram, duration_ns: u64) void {
        self.total_count += 1;
        self.sum_ns +|= duration_ns;

        for (bucket_bounds_ns, 0..) |bound, idx| {
            if (duration_ns <= bound) {
                self.counts[idx] += 1;
                return;
            }
        }
        self.counts[bucket_bounds_ns.len] += 1;
    }

    /// Returns the upper bound (ns) of the bucket containing percentile `pct` (1..100).
    pub fn percentileUpperNs(self: *const LatencyHistogram, pct: u8) u64 {
        assert(pct >= 1 and pct <= 100);
        if (self.total_count == 0) return 0;
        const target = (self.total_count * @as(u64, pct) + 99) / 100;
        var cumulative: u64 = 0;
        for (bucket_bounds_ns, 0..) |bound, idx| {
            cumulative += self.counts[idx];
            if (cumulative >= target) return bound;
        }
        return bucket_bounds_ns[bucket_bounds_ns.len - 1];
    }
};

/// Formats Prometheus text exposition output into a caller-supplied buffer.
pub fn formatPrometheus(
    hist: *const LatencyHistogram,
    spans_dropped: u64,
    out: []u8,
) error{NoSpaceLeft}![]const u8 {
    var pos: usize = 0;
    const hdr = try std.fmt.bufPrint(
        out[pos..],
        "# TYPE sluice_http_request_duration_seconds histogram\n",
        .{},
    );
    pos += hdr.len;

    var cumulative: u64 = 0;
    for (LatencyHistogram.bucket_labels, 0..) |label, idx| {
        cumulative += hist.counts[idx];
        const line = try std.fmt.bufPrint(
            out[pos..],
            "sluice_http_request_duration_seconds_bucket{{le=\"{s}\"}} {d}\n",
            .{ label, cumulative },
        );
        pos += line.len;
    }

    const sum_ms_whole = hist.sum_ns / 1_000_000_000;
    const sum_ms_frac = (hist.sum_ns % 1_000_000_000) / 1_000_000;
    const tail = try std.fmt.bufPrint(
        out[pos..],
        "sluice_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {d}\n" ++
            "sluice_http_request_duration_seconds_sum {d}.{d:0>3}\n" ++
            "sluice_http_request_duration_seconds_count {d}\n" ++
            "# TYPE sluice_spans_dropped_total counter\n" ++
            "sluice_spans_dropped_total {d}\n",
        .{ hist.total_count, sum_ms_whole, sum_ms_frac, hist.total_count, spans_dropped },
    );
    pos += tail.len;
    return out[0..pos];
}

/// Serializes up to `max_spans` records into an OTLP/HTTP JSON payload (zero heap allocation).
pub fn formatOtlpJsonBatch(
    service_name: []const u8,
    spans: []const SpanRecord,
    out: []u8,
) error{NoSpaceLeft}![]const u8 {
    var pos: usize = 0;
    const prefix = try std.fmt.bufPrint(
        out[pos..],
        "{{\"resourceSpans\":[{{\"resource\":{{\"attributes\":[{{\"key\":\"service.name\",\"value\":{{\"stringValue\":\"{s}\"}}}}]}},\"scopeSpans\":[{{\"spans\":[",
        .{service_name},
    );
    pos += prefix.len;

    for (spans, 0..) |rec, i| {
        if (i > 0) {
            if (pos >= out.len) return error.NoSpaceLeft;
            out[pos] = ',';
            pos += 1;
        }
        var trace_hex: [32]u8 = undefined;
        var span_hex: [16]u8 = undefined;
        encodeLowerHex(&rec.trace_id, &trace_hex);
        encodeLowerHex(&rec.span_id, &span_hex);
        const end_ns: i64 = rec.start_ns + @as(i64, @intCast(rec.duration_ns));

        const item = try std.fmt.bufPrint(
            out[pos..],
            "{{\"traceId\":\"{s}\",\"spanId\":\"{s}\",\"startTimeUnixNano\":\"{d}\",\"endTimeUnixNano\":\"{d}\",\"attributes\":[{{\"key\":\"http.response.status_code\",\"value\":{{\"intValue\":\"{d}\"}}}}]}}",
            .{ trace_hex, span_hex, rec.start_ns, end_ns, rec.status_code },
        );
        pos += item.len;
    }

    const suffix = try std.fmt.bufPrint(out[pos..], "]}}]}}]}}", .{});
    pos += suffix.len;
    return out[0..pos];
}

fn encodeLowerHex(bytes: []const u8, out: []u8) void {
    assert(out.len == bytes.len * 2);
    const hex = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0F];
    }
}

test "TraceContext parses and round-trips valid W3C traceparent" {
    const sample = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const parsed = TraceContext.parseTraceparent(sample) orelse return error.TestUnexpectedResult;
    var out: [55]u8 = undefined;
    parsed.formatTraceparent(&out);
    try std.testing.expectEqualStrings(sample, &out);

    try std.testing.expect(TraceContext.parseTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01") == null);
}

test "SpanRing enforces fixed capacity and counts drops" {
    var ring = SpanRing(4){};
    const rec = SpanRecord{
        .trace_id = @splat(1),
        .span_id = @splat(2),
        .start_ns = 100,
        .duration_ns = 50,
        .status_code = 200,
    };
    try std.testing.expect(ring.push(rec));
    try std.testing.expect(ring.push(rec));
    try std.testing.expect(ring.push(rec));
    try std.testing.expect(ring.push(rec));
    try std.testing.expect(!ring.push(rec));
    try std.testing.expectEqual(@as(u64, 1), ring.dropped);
    try std.testing.expect(ring.pop() != null);
    try std.testing.expectEqual(@as(u32, 3), ring.len());
}

test "LatencyHistogram, Prometheus exposition, and OTLP JSON batch serialization" {
    var hist = LatencyHistogram{};
    hist.record(400_000); // 0.4 ms
    hist.record(3_000_000); // 3 ms
    hist.record(80_000_000); // 80 ms

    try std.testing.expectEqual(@as(u64, 3), hist.total_count);
    try std.testing.expectEqual(@as(u64, 5_000_000), hist.percentileUpperNs(50));
    try std.testing.expectEqual(@as(u64, 100_000_000), hist.percentileUpperNs(99));

    var prom_buf: [2048]u8 = undefined;
    const prom = try formatPrometheus(&hist, 7, &prom_buf);
    try std.testing.expect(std.mem.indexOf(u8, prom, "sluice_http_request_duration_seconds_count 3") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "sluice_spans_dropped_total 7") != null);

    const spans = [_]SpanRecord{.{
        .trace_id = @splat(0xAB),
        .span_id = @splat(0xCD),
        .start_ns = 1_000_000,
        .duration_ns = 500_000,
        .status_code = 201,
    }};
    var otlp_buf: [1024]u8 = undefined;
    const otlp = try formatOtlpJsonBatch("sluice-edge", &spans, &otlp_buf);
    try std.testing.expect(std.mem.indexOf(u8, otlp, "\"service.name\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, otlp, "\"endTimeUnixNano\":\"1500000\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, otlp, "\"intValue\":\"201\"") != null);
}
