const std = @import("std");
const assert = std.debug.assert;

/// Keep the pool at a stable address until all outstanding callbacks release their slots.
pub fn ResponsePool(comptime Tag: type, comptime capacity: usize) type {
    return struct {
        const Self = @This();

        slots: [capacity]Slot = @splat(.{}),

        pub const Slot = struct {
            in_use: std.atomic.Value(bool) = .init(false),
            data: [65536]u8 = undefined,
            start: usize = 0,
            len: usize = 0,
            off: usize = 0,

            // Capture the tag in the slot type without storing it in each buffer.
            comptime {
                _ = Tag;
            }

            pub fn nextFn(ctx: *anyopaque, out: []u8) anyerror!?u32 {
                const self: *Slot = @ptrCast(@alignCast(ctx));
                if (self.off >= self.len) return null;
                const n = @min(self.len - self.off, out.len);
                const begin = self.start + self.off;
                @memcpy(out[0..n], self.data[begin..][0..n]);
                self.off += n;
                return @intCast(n);
            }

            pub fn releaseFn(ctx: *anyopaque) void {
                const self: *Slot = @ptrCast(@alignCast(ctx));
                assert(self.in_use.load(.monotonic));
                self.start = 0;
                self.len = 0;
                self.off = 0;
                self.in_use.store(false, .release);
            }
        };

        pub fn acquire(self: *Self) ?*Slot {
            for (&self.slots) |*slot| {
                if (slot.in_use.cmpxchgStrong(false, true, .acquire, .monotonic) != null) continue;
                slot.start = 0;
                slot.len = 0;
                slot.off = 0;
                return slot;
            }
            return null;
        }

        pub fn inUse(self: *const Self) usize {
            var count: usize = 0;
            for (&self.slots) |*slot| count += @intFromBool(slot.in_use.load(.acquire));
            return count;
        }

        /// Requires quiescent slots. Only a slot's owner may inspect its cursors.
        pub fn assertInvariants(self: *const Self) void {
            for (&self.slots) |*slot| {
                assert(slot.start <= slot.data.len);
                assert(slot.len <= slot.data.len - slot.start);
                assert(slot.off <= slot.len);
                if (!slot.in_use.load(.acquire)) assert(slot.start == 0 and slot.len == 0 and slot.off == 0);
            }
        }
    };
}

test "different tags give equal-capacity pools distinct slot pointer types" {
    const A = ResponsePool(struct {}, 2);
    const B = ResponsePool(struct {}, 2);
    comptime assert(*A.Slot != *B.Slot);
}

test "delayed release after a partial read frees only the originating slot" {
    const Pool = ResponsePool(struct {}, 2);
    var first: Pool = .{};
    var second: Pool = .{};
    const t = std.testing;

    const slot = first.acquire().?;
    const held = first.acquire().?;
    try t.expect(first.acquire() == null);
    try t.expectEqual(2, first.inUse());
    try t.expectEqual(0, second.inUse());

    @memcpy(slot.data[0..7], "[range]");
    slot.start = 1;
    slot.len = 5;
    const ctx: *anyopaque = slot;
    const next: *const fn (*anyopaque, []u8) anyerror!?u32 = Pool.Slot.nextFn;
    const release: *const fn (*anyopaque) void = Pool.Slot.releaseFn;
    var out: [3]u8 = undefined;
    try t.expectEqual(3, (try next(ctx, &out)).?);
    try t.expectEqualStrings("ran", &out);
    try t.expectEqual(3, slot.off);
    first.assertInvariants();

    const other = second.acquire().?;
    @memcpy(other.data[0..3], "two");
    other.len = 3;
    try t.expect(first.acquire() == null);
    release(ctx);
    first.assertInvariants();
    try t.expectEqual(1, first.inUse());
    try t.expect(held.in_use.load(.acquire));
    try t.expectEqual(1, second.inUse());

    const reused = first.acquire().?;
    try t.expect(reused == slot);
    try t.expect(reused.start == 0 and reused.len == 0 and reused.off == 0);
    try t.expect(try next(reused, &out) == null);
    try t.expectEqual(3, (try next(other, &out)).?);
    try t.expectEqualStrings("two", &out);
    release(other);
    try t.expectEqual(2, first.inUse());
    release(held);
    release(reused);
    try t.expectEqual(0, first.inUse());
    try t.expectEqual(0, second.inUse());
    first.assertInvariants();
    second.assertInvariants();
}

test "range stream resumes after prefetch and stays held through EOF" {
    const Pool = ResponsePool(struct {}, 1);
    var pool: Pool = .{};
    const slot = pool.acquire().?;
    var out: [4096]u8 = undefined;
    slot.len = out.len + 3;
    slot.start = slot.data.len - slot.len;
    @memset(slot.data[slot.start..][0..out.len], 'x');
    @memcpy(slot.data[slot.data.len - 3 ..], "end");
    pool.assertInvariants();

    const t = std.testing;
    try t.expectEqual(out.len, (try Pool.Slot.nextFn(slot, &out)).?);
    try t.expect(std.mem.allEqual(u8, &out, 'x'));
    try t.expectEqual(3, (try Pool.Slot.nextFn(slot, &out)).?);
    try t.expectEqualStrings("end", out[0..3]);
    try t.expect(try Pool.Slot.nextFn(slot, &out) == null);
    try t.expect(pool.acquire() == null);
    pool.assertInvariants();
    Pool.Slot.releaseFn(slot);
    try t.expectEqual(0, pool.inUse());
    pool.assertInvariants();
}

test "concurrent producers cannot share a response slot" {
    const Pool = ResponsePool(struct {}, 1);
    const Fixture = struct {
        pool: Pool = .{},
        writers: std.atomic.Value(u32) = .init(0),
        overlap: std.atomic.Value(bool) = .init(false),

        fn exercise(self: *@This()) void {
            for (0..8192) |_| {
                const slot = self.pool.acquire() orelse continue;
                if (self.writers.fetchAdd(1, .acq_rel) != 0) self.overlap.store(true, .release);
                std.atomic.spinLoopHint();
                _ = self.writers.fetchSub(1, .acq_rel);
                Pool.Slot.releaseFn(slot);
            }
        }
    };
    var fixture: Fixture = .{};
    const other = try std.Thread.spawn(.{}, Fixture.exercise, .{&fixture});
    fixture.exercise();
    other.join();
    try std.testing.expect(!fixture.overlap.load(.acquire));
    try std.testing.expectEqual(0, fixture.pool.inUse());
    fixture.pool.assertInvariants();
}
