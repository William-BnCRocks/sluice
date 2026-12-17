//! telemetry: Pure-Zig W3C traceparent parser/formatter, bounded span ring
//! buffer with drop-on-full backpressure, fixed-bucket latency histogram,
//! lock-protected atomic latency histogram, Prometheus text exposition formatter
//! with optional custom metric lines, OTLP/HTTP JSON span serializer, and an
//! opt-in bounded OTLP/HTTP span exporter (`otlp_export`).

const std = @import("std");
const assert = std.debug.assert;

pub const otlp_proto = @import("otlp_proto.zig");
pub const otlp_export = @import("otlp_export.zig");
pub const otlp_resolve = @import("otlp_resolve.zig");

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

/// Bounded OTLP span name stored inline so span records stay fixed-size and
/// own their bytes. Holds 1-`bytes_max` visible ASCII bytes without `"` or `\`.
pub const SpanName = struct {
    pub const bytes_max = 48;
    pub const default = "HTTP";

    bytes: [bytes_max]u8 = default.* ++ @as([bytes_max - default.len]u8, @splat(0)),
    len: u8 = default.len,

    /// Returns `"{method} {route}"`, or `method` alone when `route` is null or
    /// does not fit, or `"HTTP"` when `method` is not a valid name.
    pub fn init(method: []const u8, route: ?[]const u8) SpanName {
        var out: SpanName = .{};
        if (method.len == 0 or method.len > bytes_max or !validBytes(method)) return out;
        @memcpy(out.bytes[0..method.len], method);
        out.len = @intCast(method.len);
        const r = route orelse return out;
        if (r.len == 0 or method.len + 1 + r.len > bytes_max or !validBytes(r)) return out;
        out.bytes[method.len] = ' ';
        @memcpy(out.bytes[method.len + 1 ..][0..r.len], r);
        out.len = @intCast(method.len + 1 + r.len);
        return out;
    }

    /// Always a nonempty JSON-safe name, even if the fields were set directly.
    pub fn slice(self: *const SpanName) []const u8 {
        if (self.len == 0 or self.len > bytes_max) return default;
        const name = self.bytes[0..self.len];
        return if (validBytes(name)) name else default;
    }

    fn validBytes(bytes: []const u8) bool {
        for (bytes) |ch| if (ch < 0x20 or ch >= 0x7f or ch == '"' or ch == '\\') return false;
        return true;
    }
};

pub const SpanRecord = struct {
    trace_id: [16]u8,
    span_id: [8]u8,
    parent_span_id: ?[8]u8 = null,
    name: SpanName = .{},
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

/// Multi-threaded latency histogram providing consistent snapshots of bucket counts,
/// `total_count`, and `sum_ns`.
pub const AtomicLatencyHistogram = struct {
    pub const bucket_count: usize = LatencyHistogram.bucket_bounds_ns.len + 1;

    lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    counts: [bucket_count]std.atomic.Value(u64) = @splat(std.atomic.Value(u64).init(0)),
    total_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    sum_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn init() AtomicLatencyHistogram {
        return .{};
    }

    fn acquireLock(self: *AtomicLatencyHistogram) void {
        while (self.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn releaseLock(self: *AtomicLatencyHistogram) void {
        self.lock.store(0, .release);
    }

    pub fn record(self: *AtomicLatencyHistogram, duration_ns: u64) void {
        self.acquireLock();
        defer self.releaseLock();

        _ = self.total_count.fetchAdd(1, .monotonic);
        self.sum_ns.store(self.sum_ns.load(.monotonic) +| duration_ns, .monotonic);

        for (LatencyHistogram.bucket_bounds_ns, 0..) |bound, idx| {
            if (duration_ns <= bound) {
                _ = self.counts[idx].fetchAdd(1, .monotonic);
                return;
            }
        }
        _ = self.counts[LatencyHistogram.bucket_bounds_ns.len].fetchAdd(1, .monotonic);
    }

    /// Takes a consistent non-atomic `LatencyHistogram` snapshot where `counts`,
    /// `total_count`, and `sum_ns` come from the exact same recorded state.
    pub fn snapshot(self: *AtomicLatencyHistogram) LatencyHistogram {
        self.acquireLock();
        defer self.releaseLock();

        var out = LatencyHistogram{};
        for (0..bucket_count) |idx| {
            out.counts[idx] = self.counts[idx].load(.monotonic);
        }
        out.total_count = self.total_count.load(.monotonic);
        out.sum_ns = self.sum_ns.load(.monotonic);
        return out;
    }

    pub fn percentileUpperNs(self: *AtomicLatencyHistogram, pct: u8) u64 {
        const snap = self.snapshot();
        return snap.percentileUpperNs(pct);
    }
};

pub const MetricType = enum(u8) {
    counter,
    gauge,

    pub fn label(self: MetricType) []const u8 {
        return switch (self) {
            .counter => "counter",
            .gauge => "gauge",
        };
    }
};

pub const MetricLine = struct {
    name: []const u8,
    kind: MetricType = .counter,
    labels: ?[]const u8 = null,
    value: u64,
};

fn isCleanMetricName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    for (name, 0..) |c, i| {
        const ok_first = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_' or c == ':';
        const ok_rest = ok_first or (c >= '0' and c <= '9');
        if (i == 0 and !ok_first) return false;
        if (i > 0 and !ok_rest) return false;
    }
    return true;
}

fn isReservedBuiltInMetricName(name: []const u8) bool {
    return std.mem.eql(u8, name, "sluice_http_request_duration_seconds") or
        std.mem.eql(u8, name, "sluice_http_request_duration_seconds_bucket") or
        std.mem.eql(u8, name, "sluice_http_request_duration_seconds_sum") or
        std.mem.eql(u8, name, "sluice_http_request_duration_seconds_count") or
        std.mem.eql(u8, name, "sluice_spans_dropped_total");
}

fn isLabelIdentStart(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_';
}

fn isLabelIdentContinue(c: u8) bool {
    return isLabelIdentStart(c) or (c >= '0' and c <= '9');
}

const LabelPair = struct {
    name: []const u8,
    value: []const u8,
};

fn parseMetricLabelPairs(labels: []const u8, out: *[32]LabelPair) ?usize {
    if (labels.len == 0 or labels.len > 256) return null;
    if (!std.unicode.utf8ValidateSlice(labels)) return null;
    for (labels) |c| {
        if (c == '\r' or c == '\n' or c == 0) return null;
    }

    var count: usize = 0;
    var idx: usize = 0;
    while (true) {
        while (idx < labels.len and (labels[idx] == ' ' or labels[idx] == '\t')) : (idx += 1) {}
        if (idx >= labels.len or !isLabelIdentStart(labels[idx])) return null;
        const name_start = idx;
        idx += 1;
        while (idx < labels.len and isLabelIdentContinue(labels[idx])) : (idx += 1) {}
        const label_name = labels[name_start..idx];
        if (std.mem.eql(u8, label_name, "__name__")) return null;
        for (out[0..count]) |prev| {
            if (std.mem.eql(u8, prev.name, label_name)) return null;
        }
        if (count >= out.len) return null;
        while (idx < labels.len and (labels[idx] == ' ' or labels[idx] == '\t')) : (idx += 1) {}
        if (idx >= labels.len or labels[idx] != '=') return null;
        idx += 1;
        while (idx < labels.len and (labels[idx] == ' ' or labels[idx] == '\t')) : (idx += 1) {}
        if (idx >= labels.len or labels[idx] != '"') return null;
        idx += 1;
        const val_start = idx;

        var closed = false;
        var val_end: usize = idx;
        while (idx < labels.len) {
            const ch = labels[idx];
            if (ch == '"') {
                val_end = idx;
                idx += 1;
                closed = true;
                break;
            }
            idx += 1;
            if (ch == '\\') {
                if (idx >= labels.len) return null;
                const esc = labels[idx];
                if (esc != '\\' and esc != '"' and esc != 'n') return null;
                idx += 1;
            }
        }
        if (!closed) return null;

        out[count] = .{ .name = label_name, .value = labels[val_start..val_end] };
        count += 1;

        while (idx < labels.len and (labels[idx] == ' ' or labels[idx] == '\t')) : (idx += 1) {}
        if (idx == labels.len) return count;
        if (labels[idx] != ',') return null;
        idx += 1;
        while (idx < labels.len and (labels[idx] == ' ' or labels[idx] == '\t')) : (idx += 1) {}
        if (idx == labels.len) return count;
    }
}

/// Validates complete Prometheus label-list syntax: `k="v"(,k2="v2")*` (with optional
/// whitespace around `,` and `=`, and valid `\\`, `\"`, `\n` escapes inside quoted values).
fn isCleanMetricLabels(labels: []const u8) bool {
    var pairs: [32]LabelPair = undefined;
    return parseMetricLabelPairs(labels, &pairs) != null;
}

/// Compares two Prometheus label strings for order- and whitespace-independent equivalence.
fn areMetricLabelsEquivalent(a_opt: ?[]const u8, b_opt: ?[]const u8) bool {
    if (a_opt == null and b_opt == null) return true;
    const a_raw = a_opt orelse return false;
    const b_raw = b_opt orelse return false;
    var pairs_a: [32]LabelPair = undefined;
    var pairs_b: [32]LabelPair = undefined;
    const count_a = parseMetricLabelPairs(a_raw, &pairs_a) orelse return false;
    const count_b = parseMetricLabelPairs(b_raw, &pairs_b) orelse return false;
    if (count_a != count_b) return false;
    for (pairs_a[0..count_a]) |pa| {
        var matched = false;
        for (pairs_b[0..count_b]) |pb| {
            if (std.mem.eql(u8, pa.name, pb.name) and std.mem.eql(u8, pa.value, pb.value)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }
    return true;
}

/// Formats Prometheus text exposition output into a caller-supplied buffer.
pub fn formatPrometheus(
    hist: *const LatencyHistogram,
    spans_dropped: u64,
    out: []u8,
) error{NoSpaceLeft}![]const u8 {
    return formatPrometheusWithMetrics(hist, spans_dropped, &.{}, out) catch |err| switch (err) {
        error.NoSpaceLeft => return error.NoSpaceLeft,
        error.InvalidMetric => unreachable,
    };
}

/// Formats Sluice's request duration histogram and dropped-span counter plus
/// caller-supplied custom `MetricLine` entries in a single zero-allocation pass.
/// Groups samples by metric family so each family emits exactly one `# TYPE` header.
pub fn formatPrometheusWithMetrics(
    hist: *const LatencyHistogram,
    spans_dropped: u64,
    extra_metrics: []const MetricLine,
    out: []u8,
) error{ NoSpaceLeft, InvalidMetric }![]const u8 {
    // First validate all custom metrics, built-in name collisions, and family kind consistency.
    for (extra_metrics, 0..) |m, i| {
        if (!isCleanMetricName(m.name) or isReservedBuiltInMetricName(m.name)) {
            return error.InvalidMetric;
        }
        if (m.labels) |lbls| {
            if (!isCleanMetricLabels(lbls)) return error.InvalidMetric;
        }
        for (extra_metrics[0..i]) |prev| {
            if (std.mem.eql(u8, prev.name, m.name)) {
                if (prev.kind != m.kind) return error.InvalidMetric;
                if (areMetricLabelsEquivalent(prev.labels, m.labels)) return error.InvalidMetric;
            }
        }
    }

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

    // Emit each distinct custom metric family once, followed by all samples in that family.
    for (extra_metrics, 0..) |family, i| {
        var already_emitted = false;
        for (extra_metrics[0..i]) |prev| {
            if (std.mem.eql(u8, prev.name, family.name)) {
                already_emitted = true;
                break;
            }
        }
        if (already_emitted) continue;

        const type_line = try std.fmt.bufPrint(
            out[pos..],
            "# TYPE {s} {s}\n",
            .{ family.name, family.kind.label() },
        );
        pos += type_line.len;

        for (extra_metrics[i..]) |m| {
            if (!std.mem.eql(u8, m.name, family.name)) continue;
            if (m.labels) |lbls| {
                const entry = try std.fmt.bufPrint(
                    out[pos..],
                    "{s}{{{s}}} {d}\n",
                    .{ m.name, lbls, m.value },
                );
                pos += entry.len;
            } else {
                const entry = try std.fmt.bufPrint(
                    out[pos..],
                    "{s} {d}\n",
                    .{ m.name, m.value },
                );
                pos += entry.len;
            }
        }
    }

    return out[0..pos];
}

/// Serializes up to `max_spans` records into an OTLP/HTTP JSON payload (zero heap allocation).
pub fn formatOtlpJsonBatch(
    service_name: []const u8,
    spans: []const SpanRecord,
    out: []u8,
) error{NoSpaceLeft}![]const u8 {
    var pos: usize = 0;
    try appendSlice(
        out,
        &pos,
        "{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":",
    );
    try appendJsonString(out, &pos, service_name);
    try appendSlice(out, &pos, "}}]},\"scopeSpans\":[{\"spans\":[");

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
        var parent_buf: [40]u8 = undefined;
        const parent_field = if (rec.parent_span_id) |parent|
            std.fmt.bufPrint(&parent_buf, "\"parentSpanId\":\"{s}\",", .{std.fmt.bytesToHex(parent, .lower)}) catch unreachable
        else
            "";
        const end_ns = rec.start_ns +| (std.math.cast(i64, rec.duration_ns) orelse std.math.maxInt(i64));

        const item = try std.fmt.bufPrint(
            out[pos..],
            "{{\"traceId\":\"{s}\",\"spanId\":\"{s}\",{s}\"name\":\"{s}\",\"startTimeUnixNano\":\"{d}\",\"endTimeUnixNano\":\"{d}\",\"attributes\":[{{\"key\":\"http.response.status_code\",\"value\":{{\"intValue\":\"{d}\"}}}}]}}",
            .{ trace_hex, span_hex, parent_field, rec.name.slice(), rec.start_ns, end_ns, rec.status_code },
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

pub const AccessLogEntry = struct {
    timestamp_ns: i64 = 0,
    method: []const u8,
    path: []const u8,
    host: []const u8 = "",
    route_id: []const u8 = "",
    upstream: []const u8 = "",
    status_code: u16,
    duration_ns: u64,
    upstream_duration_ns: ?u64 = null,
    request_bytes: u64 = 0,
    response_bytes: u64 = 0,
    peer_ip: []const u8 = "",
    protocol: []const u8 = "HTTP/1.1",
    trace_id: ?[16]u8 = null,
    span_id: ?[8]u8 = null,
};

pub const AccessLogHook = struct {
    ctx: ?*anyopaque = null,
    emit_fn: *const fn (ctx: ?*anyopaque, entry: *const AccessLogEntry) void,

    pub fn emit(self: AccessLogHook, entry: *const AccessLogEntry) void {
        self.emit_fn(self.ctx, entry);
    }
};

fn appendSlice(out: []u8, pos: *usize, slice: []const u8) error{NoSpaceLeft}!void {
    if (slice.len > out.len - pos.*) return error.NoSpaceLeft;
    @memcpy(out[pos.* .. pos.* + slice.len], slice);
    pos.* += slice.len;
}

/// Writes `raw` as a strictly escaped RFC 8259 JSON string (including surrounding quotes).
/// Escapes quotes, backslashes, all ASCII control characters (< 0x20), and replaces invalid
/// UTF-8 byte sequences with `\ufffd` so untrusted HTTP fields never produce malformed JSON.
fn appendJsonString(out: []u8, pos: *usize, raw: []const u8) error{NoSpaceLeft}!void {
    const hex = "0123456789abcdef";
    try appendSlice(out, pos, "\"");

    var i: usize = 0;
    while (i < raw.len) {
        const b = raw[i];
        switch (b) {
            '"' => {
                try appendSlice(out, pos, "\\\"");
                i += 1;
            },
            '\\' => {
                try appendSlice(out, pos, "\\\\");
                i += 1;
            },
            0x08 => {
                try appendSlice(out, pos, "\\b");
                i += 1;
            },
            0x0C => {
                try appendSlice(out, pos, "\\f");
                i += 1;
            },
            '\n' => {
                try appendSlice(out, pos, "\\n");
                i += 1;
            },
            '\r' => {
                try appendSlice(out, pos, "\\r");
                i += 1;
            },
            '\t' => {
                try appendSlice(out, pos, "\\t");
                i += 1;
            },
            0x00...0x07, 0x0B, 0x0E...0x1F => {
                const esc = [_]u8{ '\\', 'u', '0', '0', hex[b >> 4], hex[b & 0x0F] };
                try appendSlice(out, pos, &esc);
                i += 1;
            },
            0x20...0x21, 0x23...0x5B, 0x5D...0x7F => {
                try appendSlice(out, pos, raw[i .. i + 1]);
                i += 1;
            },
            else => {
                const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
                    try appendSlice(out, pos, "\\ufffd");
                    i += 1;
                    continue;
                };
                if (seq_len <= raw.len - i and std.unicode.utf8ValidateSlice(raw[i .. i + seq_len])) {
                    try appendSlice(out, pos, raw[i .. i + seq_len]);
                    i += seq_len;
                } else {
                    try appendSlice(out, pos, "\\ufffd");
                    i += 1;
                }
            },
        }
    }

    try appendSlice(out, pos, "\"");
}

/// Formats a single `AccessLogEntry` as an RFC 8259 JSON object into `out` with
/// zero heap allocation.
pub fn formatAccessLogJson(
    entry: *const AccessLogEntry,
    out: []u8,
) error{NoSpaceLeft}![]const u8 {
    var pos: usize = 0;

    const ts_part = try std.fmt.bufPrint(out[pos..], "{{\"timestamp_ns\":{d},\"method\":", .{entry.timestamp_ns});
    pos += ts_part.len;
    try appendJsonString(out, &pos, entry.method);

    try appendSlice(out, &pos, ",\"path\":");
    try appendJsonString(out, &pos, entry.path);

    try appendSlice(out, &pos, ",\"host\":");
    try appendJsonString(out, &pos, entry.host);

    try appendSlice(out, &pos, ",\"route_id\":");
    try appendJsonString(out, &pos, entry.route_id);

    try appendSlice(out, &pos, ",\"upstream\":");
    try appendJsonString(out, &pos, entry.upstream);

    const metrics_part = try std.fmt.bufPrint(
        out[pos..],
        ",\"status_code\":{d},\"duration_ns\":{d},\"upstream_duration_ns\":",
        .{ entry.status_code, entry.duration_ns },
    );
    pos += metrics_part.len;
    if (entry.upstream_duration_ns) |up_ns| {
        const up_part = try std.fmt.bufPrint(out[pos..], "{d}", .{up_ns});
        pos += up_part.len;
    } else {
        try appendSlice(out, &pos, "null");
    }

    const bytes_part = try std.fmt.bufPrint(
        out[pos..],
        ",\"request_bytes\":{d},\"response_bytes\":{d},\"peer_ip\":",
        .{ entry.request_bytes, entry.response_bytes },
    );
    pos += bytes_part.len;
    try appendJsonString(out, &pos, entry.peer_ip);

    try appendSlice(out, &pos, ",\"protocol\":");
    try appendJsonString(out, &pos, entry.protocol);

    try appendSlice(out, &pos, ",\"trace_id\":");
    if (entry.trace_id) |tid| {
        var trace_hex: [32]u8 = undefined;
        encodeLowerHex(&tid, &trace_hex);
        try appendSlice(out, &pos, "\"");
        try appendSlice(out, &pos, &trace_hex);
        try appendSlice(out, &pos, "\"");
    } else {
        try appendSlice(out, &pos, "null");
    }

    try appendSlice(out, &pos, ",\"span_id\":");
    if (entry.span_id) |sid| {
        var span_hex: [16]u8 = undefined;
        encodeLowerHex(&sid, &span_hex);
        try appendSlice(out, &pos, "\"");
        try appendSlice(out, &pos, &span_hex);
        try appendSlice(out, &pos, "\"");
    } else {
        try appendSlice(out, &pos, "null");
    }

    try appendSlice(out, &pos, "}");
    return out[0..pos];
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
    try std.testing.expect(std.mem.indexOf(u8, otlp, "\"name\":\"HTTP\"") != null);
}

test "OTLP JSON batch escapes the service name and fails cleanly when short" {
    const spans = [_]SpanRecord{.{
        .trace_id = @splat(0x01),
        .span_id = @splat(0x02),
        .start_ns = 10,
        .duration_ns = 5,
        .status_code = 200,
    }};
    const service = "edge \"a\"\\b\n\x01\x7f caf\xc3\xa9 \xe2\x82\xac";
    var buf: [1024]u8 = undefined;
    const otlp = try formatOtlpJsonBatch(service, &spans, &buf);
    try std.testing.expect(std.mem.indexOf(
        u8,
        otlp,
        "\"stringValue\":\"edge \\\"a\\\"\\\\b\\n\\u0001\x7f caf\xc3\xa9 \xe2\x82\xac\"}",
    ) != null);

    // The payload is one valid JSON document whose service name round-trips exactly.
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, otlp, .{});
    defer parsed.deinit();
    const resource = parsed.value.object.get("resourceSpans").?.array.items[0].object.get("resource").?;
    const attribute = resource.object.get("attributes").?.array.items[0];
    try std.testing.expectEqualStrings("service.name", attribute.object.get("key").?.string);
    try std.testing.expectEqualStrings(
        service,
        attribute.object.get("value").?.object.get("stringValue").?.string,
    );
    const otlp_len = otlp.len;

    // Every shorter buffer reports NoSpaceLeft rather than a truncated payload.
    for (0..otlp_len) |len| {
        try std.testing.expectError(error.NoSpaceLeft, formatOtlpJsonBatch(service, &spans, buf[0..len]));
    }
}

test "SpanName stays bounded, nonempty and JSON-safe" {
    try std.testing.expectEqualStrings("HTTP", (SpanName{}).slice());
    try std.testing.expectEqualStrings("GET /healthz", SpanName.init("GET", "/healthz").slice());
    try std.testing.expectEqualStrings("POST", SpanName.init("POST", null).slice());
    const long: [SpanName.bytes_max]u8 = @splat('a');
    try std.testing.expectEqualStrings("GET", SpanName.init("GET", &long).slice());
    try std.testing.expectEqualStrings("GET", SpanName.init("GET", "/a\"b").slice());
    try std.testing.expectEqualStrings("HTTP", SpanName.init("", "/x").slice());
    try std.testing.expectEqualStrings("HTTP", SpanName.init(&long ++ "a", null).slice());
    var forged: SpanName = .{ .len = 2 };
    forged.bytes[0] = '"';
    try std.testing.expectEqualStrings("HTTP", forged.slice());
    forged.len = 0;
    try std.testing.expectEqualStrings("HTTP", forged.slice());
}

test "AtomicLatencyHistogram and formatPrometheusWithMetrics validate label grammar and group families" {
    var atomic_hist = AtomicLatencyHistogram.init();
    atomic_hist.record(200_000);
    atomic_hist.record(2_000_000);
    const snap = atomic_hist.snapshot();
    try std.testing.expectEqual(@as(u64, 2), snap.total_count);
    try std.testing.expectEqual(@as(u64, 500_000), atomic_hist.percentileUpperNs(50));

    var prom_buf: [2048]u8 = undefined;
    const extra = [_]MetricLine{
        .{ .name = "app_requests_total", .kind = .counter, .labels = "method=\"GET\",path=\"/v1/{id}\"", .value = 42 },
        .{ .name = "app_requests_total", .kind = .counter, .labels = "method=\"POST\",note=\"a\\\"b\"", .value = 7 },
        .{ .name = "app_active_workers", .kind = .gauge, .labels = "pool=\"primary\"", .value = 4 },
    };
    const prom = try formatPrometheusWithMetrics(&snap, 0, &extra, &prom_buf);
    try std.testing.expect(std.mem.indexOf(u8, prom, "# TYPE app_requests_total counter\napp_requests_total{method=\"GET\",path=\"/v1/{id}\"} 42\napp_requests_total{method=\"POST\",note=\"a\\\"b\"} 7\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, prom, "app_active_workers{pool=\"primary\"} 4\n") != null);

    // Unterminated quote in label value -> InvalidMetric
    const bad_label = [_]MetricLine{
        .{ .name = "app_workers", .labels = "pool=\"primary", .value = 1 },
    };
    try std.testing.expectError(error.InvalidMetric, formatPrometheusWithMetrics(&snap, 0, &bad_label, &prom_buf));

    // Conflicting kinds within the same metric family -> InvalidMetric
    const bad_family = [_]MetricLine{
        .{ .name = "app_mixed", .kind = .counter, .value = 1 },
        .{ .name = "app_mixed", .kind = .gauge, .value = 2 },
    };
    try std.testing.expectError(error.InvalidMetric, formatPrometheusWithMetrics(&snap, 0, &bad_family, &prom_buf));

    // Collision with built-in metric family -> InvalidMetric
    const bad_builtin = [_]MetricLine{
        .{ .name = "sluice_spans_dropped_total", .kind = .counter, .value = 1 },
    };
    try std.testing.expectError(error.InvalidMetric, formatPrometheusWithMetrics(&snap, 0, &bad_builtin, &prom_buf));

    // Duplicate sample with identical name and null/matching/reordered labels -> InvalidMetric
    const dup_null = [_]MetricLine{
        .{ .name = "app_up", .kind = .gauge, .value = 1 },
        .{ .name = "app_up", .kind = .gauge, .value = 1 },
    };
    try std.testing.expectError(error.InvalidMetric, formatPrometheusWithMetrics(&snap, 0, &dup_null, &prom_buf));
    const dup_lbl = [_]MetricLine{
        .{ .name = "app_up", .kind = .gauge, .labels = "env=\"prod\"", .value = 1 },
        .{ .name = "app_up", .kind = .gauge, .labels = "env=\"prod\"", .value = 2 },
    };
    try std.testing.expectError(error.InvalidMetric, formatPrometheusWithMetrics(&snap, 0, &dup_lbl, &prom_buf));
    const dup_reordered = [_]MetricLine{
        .{ .name = "app_up", .kind = .gauge, .labels = "a=\"1\",b=\"2\"", .value = 1 },
        .{ .name = "app_up", .kind = .gauge, .labels = "b = \"2\", a = \"1\",", .value = 2 },
    };
    try std.testing.expectError(error.InvalidMetric, formatPrometheusWithMetrics(&snap, 0, &dup_reordered, &prom_buf));

    // Saturating sum_ns under lock does not wrap on u64 overflow
    atomic_hist.record(std.math.maxInt(u64));
    try std.testing.expectEqual(std.math.maxInt(u64), atomic_hist.snapshot().sum_ns);
}

test "formatAccessLogJson emits valid RFC 8259 JSON with route metadata and escaping" {
    const entry = AccessLogEntry{
        .timestamp_ns = 1_700_000_000_123_456_789,
        .method = "POST",
        .path = "/api/v1/caf\xc3\xa9?q=\"a\\b\"\x08\x0c\r\n\t\x01\xed\xa0\x80\xff",
        .host = "api.example.com",
        .route_id = "route-api-v1",
        .upstream = "10.0.0.12:8080",
        .status_code = 201,
        .duration_ns = 4_250_000,
        .upstream_duration_ns = 3_900_000,
        .request_bytes = 512,
        .response_bytes = 2048,
        .peer_ip = "203.0.113.42",
        .protocol = "HTTP/2",
        .trace_id = .{ 0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36 },
        .span_id = .{ 0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7 },
    };

    var buf: [1024]u8 = undefined;
    const json = try formatAccessLogJson(&entry, &buf);

    const ParsedLog = struct {
        timestamp_ns: i64,
        method: []const u8,
        path: []const u8,
        host: []const u8,
        route_id: []const u8,
        upstream: []const u8,
        status_code: u16,
        duration_ns: u64,
        upstream_duration_ns: ?u64,
        request_bytes: u64,
        response_bytes: u64,
        peer_ip: []const u8,
        protocol: []const u8,
        trace_id: ?[]const u8,
        span_id: ?[]const u8,
    };

    var parsed = try std.json.parseFromSlice(ParsedLog, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 1_700_000_000_123_456_789), parsed.value.timestamp_ns);
    try std.testing.expectEqualStrings("POST", parsed.value.method);
    try std.testing.expectEqualStrings("/api/v1/caf\xc3\xa9?q=\"a\\b\"\x08\x0c\r\n\t\x01\u{fffd}\u{fffd}\u{fffd}\u{fffd}", parsed.value.path);
    try std.testing.expectEqualStrings("api.example.com", parsed.value.host);
    try std.testing.expectEqualStrings("route-api-v1", parsed.value.route_id);
    try std.testing.expectEqualStrings("10.0.0.12:8080", parsed.value.upstream);
    try std.testing.expectEqual(@as(u16, 201), parsed.value.status_code);
    try std.testing.expectEqual(@as(u64, 4_250_000), parsed.value.duration_ns);
    try std.testing.expectEqual(@as(?u64, 3_900_000), parsed.value.upstream_duration_ns);
    try std.testing.expectEqual(@as(u64, 512), parsed.value.request_bytes);
    try std.testing.expectEqual(@as(u64, 2048), parsed.value.response_bytes);
    try std.testing.expectEqualStrings("203.0.113.42", parsed.value.peer_ip);
    try std.testing.expectEqualStrings("HTTP/2", parsed.value.protocol);
    try std.testing.expectEqualStrings("4bf92f3577b34da6a3ce929d0e0e4736", parsed.value.trace_id.?);
    try std.testing.expectEqualStrings("00f067aa0ba902b7", parsed.value.span_id.?);

    // Optional fields serialize as JSON null when absent, and undersized buffers fail cleanly.
    const minimal = AccessLogEntry{
        .method = "GET",
        .path = "/healthz",
        .status_code = 200,
        .duration_ns = 100,
    };
    const min_json = try formatAccessLogJson(&minimal, &buf);
    var parsed_min = try std.json.parseFromSlice(ParsedLog, std.testing.allocator, min_json, .{});
    defer parsed_min.deinit();
    try std.testing.expect(parsed_min.value.upstream_duration_ns == null);
    try std.testing.expect(parsed_min.value.trace_id == null);
    try std.testing.expect(parsed_min.value.span_id == null);

    var tiny: [32]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, formatAccessLogJson(&entry, &tiny));
}

test "AccessLogHook dispatches per-request completion metadata" {
    const Capture = struct {
        count: u32 = 0,
        last_status: u16 = 0,
        last_route_len: usize = 0,

        fn onLog(ctx: ?*anyopaque, entry: *const AccessLogEntry) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.count += 1;
            self.last_status = entry.status_code;
            self.last_route_len = entry.route_id.len;
        }
    };

    var cap = Capture{};
    const hook = AccessLogHook{
        .ctx = &cap,
        .emit_fn = Capture.onLog,
    };
    const entry = AccessLogEntry{
        .method = "GET",
        .path = "/v1/status",
        .route_id = "status-route",
        .status_code = 200,
        .duration_ns = 50_000,
    };
    hook.emit(&entry);
    try std.testing.expectEqual(@as(u32, 1), cap.count);
    try std.testing.expectEqual(@as(u16, 200), cap.last_status);
    try std.testing.expectEqual(@as(usize, 12), cap.last_route_len);
}

test {
    _ = otlp_export;
    _ = otlp_resolve;
}
