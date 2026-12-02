//! Test-only driver for `tests/otlp_tls.py`, built by `zig build otlp-tls-test`.
//!
//! `otlp-tls-fixture CA_PEM URL RESOLVER_FIXTURE ADDRESS_FILE ATTEMPT_MS`
//!
//! Exports one span to URL with one attempt and no retry. Only the roots in
//! CA_PEM are trusted, through `SpanExporter.trustOnly`; every other
//! certificate check is the exporter's own. Names resolve through the test
//! resolver helper reading ADDRESS_FILE. Prints one line of counters and the
//! milliseconds from enqueue to settlement.

const std = @import("std");
const telemetry = @import("telemetry");
const otlp_export = telemetry.otlp_export;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 6) return error.Usage;
    const attempt_ms = try std.fmt.parseInt(u32, args[5], 10);
    const command = [_][]const u8{ args[3], "file", args[4] };

    const Exporter = otlp_export.SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    try exporter.configure(gpa, try otlp_export.Endpoint.parse(args[2]), .{
        .service_name = "otlp-tls-fixture",
        .flush_interval_ms = 10,
        .attempt_timeout_ms = attempt_ms,
        .retry_max = 0,
        .shutdown_timeout_ms = 300,
        .resolver_command = &command,
    });
    {
        var bundle: std.crypto.Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        try bundle.addCertsFromFilePath(gpa, io, std.Io.Clock.real.now(io), std.Io.Dir.cwd(), args[1]);
        if (bundle.map.count() == 0) return error.EmptyTrustStore;
        // The exporter owns the bundle from here.
        exporter.trustOnly(bundle);
    }

    var worker = io.concurrent(Exporter.run, .{ exporter, io }) catch |err| {
        exporter.discard();
        return err;
    };
    defer exporter.shutdown(io, &worker);
    const started = std.Io.Clock.awake.now(io);
    if (!exporter.offer(io, .{ .trace_id = @splat(0x4b), .span_id = @splat(0x0f), .start_ns = 1, .duration_ns = 1, .status_code = 200 })) return error.SpanDropped;
    var s = exporter.stats();
    for (0..2_000) |_| {
        s = exporter.stats();
        if (s.queued + s.in_flight == 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    const elapsed = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();

    var out_buf: [256]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    try stdout.interface.print("exported={d} collector_rejected={d} unconfirmed={d} dropped={d} failed_attempts={d} elapsed_ms={d}\n", .{
        s.exported, s.collector_rejected, s.unconfirmed, s.dropped_export_failed, s.failed_attempts, elapsed,
    });
    try stdout.interface.flush();
}
