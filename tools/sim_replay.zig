//! Replay the same virtual traffic from two fresh initial states.
const std = @import("std");
const oracle = @import("sim_oracle.zig");

// Invariant assertions bypass the error return path. Preserve their stack trace
// and report the same single-seed reproducer as a failed byte comparison.
threadlocal var active_seed: ?u64 = null;
pub const panic = std.debug.FullPanic(replayPanic);

fn replayPanic(msg: []const u8, address: ?usize) noreturn {
    if (active_seed) |seed| {
        active_seed = null;
        printReplay(seed);
    }
    std.debug.defaultPanic(msg, address);
}

fn printReplay(seed: u64) void {
    const opt = switch (@import("builtin").mode) {
        .debug => "",
        .safe => " -Doptimize=ReleaseSafe",
        .fast => " -Doptimize=ReleaseFast",
        .small => " -Doptimize=ReleaseSmall",
    };
    std.debug.print("replay: zig build sim-check -Dprofile=core{s} -- --seed {d}\n", .{ opt, seed });
}

const usage = "zig build sim-check -Dprofile=core -- [--seed N] [--count 1..10000] [--trace]";
const Range = struct {
    first: u64,
    count: u32,
    trace: bool = false,

    fn parse(args: []const []const u8) !Range {
        var seed: ?u64 = null;
        var count: ?u32 = null;
        var trace = false;
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--trace")) {
                if (trace) return error.UnexpectedArgument;
                trace = true;
                continue;
            }
            if (i + 1 >= args.len) return error.MissingValue;
            const value = args[i + 1];
            if (std.mem.eql(u8, args[i], "--seed") and seed == null) {
                seed = try std.fmt.parseInt(u64, value, 0);
            } else if (std.mem.eql(u8, args[i], "--count") and count == null) {
                count = try std.fmt.parseInt(u32, value, 10);
            } else return error.UnexpectedArgument;
            i += 1;
        }
        const first = seed orelse 0;
        const n = count orelse if (seed == null) @as(u32, 64) else 1;
        if (n == 0 or n > 10_000 or first > @as(u64, std.math.maxInt(u64)) - (n - 1)) return error.InvalidRange;
        return .{ .first = first, .count = n, .trace = trace };
    }
};

fn replay(seed: u64) !u64 {
    const first = try oracle.run(seed);
    if (try oracle.run(seed) != first) return error.ReplayMismatch;
    return first;
}

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    var options: [5][]const u8 = undefined;
    var len: usize = 0;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help")) {
            std.debug.print("{s}\n", .{usage});
            return;
        }
        if (len == options.len) {
            std.debug.print("{s}\n", .{usage});
            return error.UnexpectedArgument;
        }
        options[len] = arg;
        len += 1;
    }
    const range = Range.parse(options[0..len]) catch |err| {
        std.debug.print("{s}\n", .{usage});
        return err;
    };

    var digest = std.hash.Wyhash.init(range.first);
    for (0..range.count) |offset| {
        const seed = range.first + offset;
        active_seed = seed;
        defer active_seed = null;
        const trace = replay(seed) catch |err| {
            std.debug.print("seed={d} failed with {t}\n", .{ seed, err });
            printReplay(seed);
            return err;
        };
        if (range.trace) std.debug.print("trace seed={d} digest={x:0>16}\n", .{ seed, trace });
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, trace, .little);
        digest.update(&bytes);
    }
    std.debug.print("SimStream first={d} count={d} digest={x:0>16}\n", .{ range.first, range.count, digest.final() });
}

test "one seed replays exactly once per pass and ranges never wrap" {
    const t = std.testing;
    try t.expectEqual(Range{ .first = 0, .count = 64 }, try Range.parse(&.{}));
    const last = try Range.parse(&.{ "--seed", "0xffffffffffffffff" });
    try t.expectEqual(Range{ .first = std.math.maxInt(u64), .count = 1 }, last);
    try t.expectEqual(Range{ .first = 17, .count = 25 }, try Range.parse(&.{ "--count", "25", "--seed", "17" }));
    try t.expectEqual(Range{ .first = 9, .count = 2, .trace = true }, try Range.parse(&.{ "--seed", "9", "--trace", "--count", "2" }));
    try t.expectError(error.UnexpectedArgument, Range.parse(&.{ "--trace", "--trace" }));
    try t.expectError(error.MissingValue, Range.parse(&.{"--seed"}));
    try t.expectError(error.UnexpectedArgument, Range.parse(&.{ "--seed", "0", "--seed", "1" }));
    try t.expectError(error.UnexpectedArgument, Range.parse(&.{ "--typo", "3" }));
    try t.expectError(error.InvalidRange, Range.parse(&.{ "--count", "0" }));
    try t.expectError(error.InvalidRange, Range.parse(&.{ "--count", "10001" }));
    try t.expectError(error.InvalidRange, Range.parse(&.{ "--seed", "0xffffffffffffffff", "--count", "2" }));
}

test "replay the same boundary seeds from fresh state" {
    for ([_]u64{ 0, 101, 2026, 99991, std.math.maxInt(u64) }) |seed| _ = try replay(seed);
}
