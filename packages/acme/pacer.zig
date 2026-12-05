//! acme/pacer: Injectable wall-clock and back-off waiting used by the ACME driver,
//! with an `std.Io`-backed implementation and a deterministic recording fake.

const std = @import("std");

pub const Pacer = struct {
    ctx: *anyopaque,
    /// Blocks for `seconds`; returning an error aborts the order fail-closed.
    waitFn: *const fn (ctx: *anyopaque, seconds: u32) anyerror!void,
    /// Current Unix epoch seconds, used to resolve HTTP-date `Retry-After` values.
    nowEpochFn: *const fn (ctx: *anyopaque) ?i64,

    pub fn wait(self: Pacer, seconds: u32) anyerror!void {
        return self.waitFn(self.ctx, seconds);
    }

    pub fn nowEpoch(self: Pacer) ?i64 {
        return self.nowEpochFn(self.ctx);
    }
};

/// Sleeps on the monotonic clock and reads the real-time clock through `std.Io`,
/// so cancellation of the owning task interrupts a back-off wait.
pub const IoPacer = struct {
    io: std.Io,

    pub fn pacer(self: *IoPacer) Pacer {
        return .{ .ctx = self, .waitFn = wait, .nowEpochFn = nowEpoch };
    }

    fn wait(ctx: *anyopaque, seconds: u32) anyerror!void {
        const self: *IoPacer = @ptrCast(@alignCast(ctx));
        try self.io.sleep(.fromSeconds(seconds), .awake);
    }

    fn nowEpoch(ctx: *anyopaque) ?i64 {
        const self: *IoPacer = @ptrCast(@alignCast(ctx));
        const ns = std.Io.Clock.real.now(self.io).nanoseconds;
        if (ns == 0) return null;
        return @intCast(@divFloor(ns, std.time.ns_per_s));
    }
};

/// Advances a virtual clock instead of sleeping and records every requested wait.
pub const ManualPacer = struct {
    pub const waits_max: usize = 64;

    now_epoch: i64 = 1_700_000_000,
    waits: [waits_max]u32 = @splat(0),
    wait_count: usize = 0,
    total_waited_sec: u64 = 0,

    pub fn pacer(self: *ManualPacer) Pacer {
        return .{ .ctx = self, .waitFn = wait, .nowEpochFn = nowEpoch };
    }

    pub fn recordedWaits(self: *const ManualPacer) []const u32 {
        return self.waits[0..@min(self.wait_count, waits_max)];
    }

    fn wait(ctx: *anyopaque, seconds: u32) anyerror!void {
        const self: *ManualPacer = @ptrCast(@alignCast(ctx));
        if (self.wait_count < waits_max) self.waits[self.wait_count] = seconds;
        self.wait_count += 1;
        self.total_waited_sec += seconds;
        self.now_epoch += seconds;
    }

    fn nowEpoch(ctx: *anyopaque) ?i64 {
        const self: *ManualPacer = @ptrCast(@alignCast(ctx));
        return self.now_epoch;
    }
};

test "ManualPacer advances its virtual clock and records waits" {
    var manual = ManualPacer{};
    const p = manual.pacer();
    const start = p.nowEpoch().?;
    try p.wait(3);
    try p.wait(0);
    try std.testing.expectEqual(start + 3, p.nowEpoch().?);
    try std.testing.expectEqualSlices(u32, &.{ 3, 0 }, manual.recordedWaits());
    try std.testing.expectEqual(@as(u64, 3), manual.total_waited_sec);
}

test "IoPacer reports a plausible real-time epoch and honours a zero wait" {
    var io_pacer = IoPacer{ .io = std.testing.io };
    const p = io_pacer.pacer();
    try p.wait(0);
    try std.testing.expect(p.nowEpoch().? > 1_600_000_000);
}
