//! Stable request bytes for asynchronous forwarding. One slab per lane is
//! private. The others are borrowed until completion, including stale retries.
const std = @import("std");

pub const request_max = 20 * 1024;
const page_size = 512;
const Mask = u128;
const pages = @bitSizeOf(Mask);
const slab_bytes = page_size * pages;
// 22 slabs available to a lone origin fit 66 maximum-size requests, retaining
// the former 64-request burst even with 4 KiB unusable at each slab's end.
const shared_slabs = 21;

pub fn Pool(comptime lanes: usize) type {
    const slabs = lanes + shared_slabs;
    return struct {
        const Self = @This();
        used: [slabs]Mask = @splat(0),
        bytes: [slabs][slab_bytes]u8 = undefined,

        fn maskFor(len: usize) Mask {
            std.debug.assert(len > 0 and len <= request_max);
            const n = (len + page_size - 1) / page_size;
            return (@as(Mask, 1) << @intCast(n)) - 1;
        }

        fn save(self: *Self, slab: usize, first: usize, run: Mask, src: []const u8) []const u8 {
            std.debug.assert(self.used[slab] & run == 0);
            self.used[slab] |= run;
            const start = first * page_size;
            const dst = self.bytes[slab][start..][0..src.len];
            @memcpy(dst, src);
            return dst;
        }

        fn place(self: *Self, slab: usize, mask: Mask, src: []const u8, reserved: Mask) ?[]const u8 {
            const used = self.used[slab] | reserved;
            // Spread the first three private allocations across 20 KiB windows.
            // Two small long-lived requests must not strand the third large one
            // when siblings have exhausted all shared slabs. Pack gaps afterward.
            if (slab < lanes) {
                const stride = request_max / page_size;
                inline for (0..slab_bytes / request_max) |window| {
                    const start = window * stride;
                    if (used & (maskFor(request_max) << start) == 0)
                        return self.save(slab, start, mask << start, src);
                }
            }
            var free = ~used;
            while (free != 0) {
                const first = @ctz(free);
                if (first + @popCount(mask) > pages) return null;
                const run = mask << @intCast(first);
                const blocked = run & used;
                if (blocked == 0) return self.save(slab, first, run, src);
                // No start through the last occupied page in this run can fit.
                free &= ~(@as(Mask, std.math.maxInt(Mask)) >> @intCast(@clz(blocked)));
            }
            return null;
        }

        pub fn store(self: *Self, lane: usize, src: []const u8) error{QueueFull}![]const u8 {
            return self.storeReserved(lane, src, 0);
        }

        /// Exclude a contiguous tail of the private slab for this placement only.
        pub fn storeReserved(self: *Self, lane: usize, src: []const u8, comptime reserve_bytes: usize) error{QueueFull}![]const u8 {
            comptime std.debug.assert(reserve_bytes < slab_bytes and reserve_bytes % page_size == 0);
            std.debug.assert(lane < lanes);
            const mask = maskFor(src.len);
            const reserved: Mask = if (reserve_bytes == 0) 0 else std.math.maxInt(Mask) ^ ((1 << (pages - reserve_bytes / page_size)) - 1);
            if (self.place(lane, mask, src, reserved)) |saved| return saved;
            for (lanes..slabs) |i| {
                if (self.place(i, mask, src, 0)) |saved| return saved;
            }
            return error.QueueFull;
        }

        pub fn release(self: *Self, saved: []const u8) void {
            const offset = @intFromPtr(saved.ptr) - @intFromPtr(&self.bytes);
            const slab = offset / slab_bytes;
            const start = offset % slab_bytes;
            std.debug.assert(start % page_size == 0 and start + saved.len <= slab_bytes);
            const run = maskFor(saved.len) << @intCast(start / page_size);
            std.debug.assert(self.used[slab] & run == run);
            std.crypto.secureZero(u8, self.bytes[slab][start..][0..saved.len]);
            self.used[slab] &= ~run;
        }

        pub fn empty(self: *const Self) bool {
            return std.mem.allEqual(Mask, &self.used, 0);
        }
    };
}

test "stream saturation preserves two private 4 KiB requests even after failed placement" {
    const t = std.testing;
    const pool = try t.allocator.create(Pool(1));
    defer t.allocator.destroy(pool);
    pool.* = .{};
    const request: [4096]u8 = @splat(0xac);
    var held: [(shared_slabs + 1) * (slab_bytes / request.len) - 2][]const u8 = undefined;
    for (&held) |*slot| slot.* = try pool.storeReserved(0, &request, 2 * request.len);
    try t.expectError(error.QueueFull, pool.storeReserved(0, "x", 2 * request.len));
    const first = try pool.store(0, &request);
    try t.expectError(error.QueueFull, pool.storeReserved(0, "x", 2 * request.len));
    const second = try pool.store(0, &request);
    try t.expectError(error.QueueFull, pool.store(0, "x"));
    try t.expectEqualSlices(u8, &request, first);
    pool.release(first);
    pool.release(second);
    for (held) |slot| pool.release(slot);
    try t.expect(pool.empty());
}

test "saturation protects other origins and released storage is scrubbed and reusable" {
    const t = std.testing;
    const pool = try t.allocator.create(Pool(2));
    defer t.allocator.destroy(pool);
    pool.* = .{};
    const large: [request_max]u8 = @splat(0xab);
    var held: [(shared_slabs + 1) * (slab_bytes / request_max)][]const u8 = undefined;
    for (&held) |*slot| slot.* = try pool.store(0, &large);
    try t.expectError(error.QueueFull, pool.store(0, &large));
    // Reuse a hole after differently sized requests. With naive first-fit a
    // small survivor can split the only remaining maximum-size window.
    const first = try pool.store(1, large[0..8192]);
    const second = try pool.store(1, large[0..4096]);
    const third = try pool.store(1, &large);
    pool.release(first);
    const sibling = try pool.store(1, &large);
    pool.release(second);
    const replacement = try pool.store(1, &large);
    pool.release(third);
    pool.release(replacement);
    pool.release(held[1]);
    try t.expect(std.mem.allEqual(u8, held[1], 0));
    const short = try pool.store(0, "short");
    try t.expectEqualSlices(u8, &large, held[2]);
    try t.expectEqualSlices(u8, &large, sibling);
    pool.release(short);
    held[1] = try pool.store(0, &large);
    pool.release(sibling);
    // Fill even the last 4 KiB in each borrowed slab. A fresh sibling can
    // still use all sixteen upstream connections with 4 KiB requests.
    var tails: [shared_slabs + 1][]const u8 = undefined;
    for (&tails) |*slot| slot.* = try pool.store(0, large[0..4096]);
    try t.expectError(error.QueueFull, pool.store(0, "x"));
    var burst: [16][]const u8 = undefined;
    for (&burst) |*slot| slot.* = try pool.store(1, large[0..4096]);
    try t.expectError(error.QueueFull, pool.store(1, "x"));
    for (burst) |slot| pool.release(slot);
    for (tails) |slot| pool.release(slot);
    for (held) |slot| pool.release(slot);
    try t.expect(pool.empty());
}

test "fragmented allocation preserves live contents and rolls back exhausted stores" {
    const t = std.testing;
    const pool = try t.allocator.create(Pool(8));
    defer t.allocator.destroy(pool);
    var source: [request_max]u8 = undefined;
    var held: [512]?[]const u8 = @splat(null);
    const sizes = [_]usize{ 1, 511, 512, 513, 4096, 8193, 16384, request_max };
    for (0..4) |seed| {
        pool.* = .{};
        var prng = std.Random.Xoshiro256.init(seed);
        const rnd = prng.random();
        for (0..4096) |_| {
            const index = rnd.uintLessThan(usize, held.len);
            const marker: u8 = @truncate(index);
            if (held[index]) |bytes| {
                try t.expect(std.mem.allEqual(u8, bytes, marker));
                pool.release(bytes);
                held[index] = null;
            } else {
                const n = sizes[rnd.uintLessThan(usize, sizes.len)];
                @memset(source[0..n], marker);
                const before = pool.used;
                held[index] = pool.store(index % 8, source[0..n]) catch {
                    try t.expectEqualSlices(Mask, &before, &pool.used);
                    continue;
                };
            }
        }
        for (&held, 0..) |*slot, index| {
            const bytes = slot.* orelse continue;
            try t.expect(std.mem.allEqual(u8, bytes, @truncate(index)));
            pool.release(bytes);
            slot.* = null;
        }
        try t.expect(pool.empty());
    }
}
