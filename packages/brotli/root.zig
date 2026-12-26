//! brotli: pure-Zig streaming decoder for RFC 7932.
//!
//! `Decompress` is a `std.Io.Reader` over a compressed `std.Io.Reader`. It is
//! independent of sockets, files and the operating system. All input is
//! untrusted: limits bound the output, the expansion ratio and the window, and
//! each kind of failure has its own error.
//!
//! Memory use is bounded by the stream's window (at most 16 MiB) plus
//! `overhead_bytes_max`, and follows the output for a stream that is shorter
//! than its window. While the window grows its smaller predecessor, at most half
//! the size, exists as well.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const tables = @import("tables.zig");

/// Windows defined by RFC 7932 are `1 << window_bits` bytes.
pub const window_bits_min = 10;
pub const window_bits_max = 24;
/// Largest allocation total besides the window: prefix codes and context maps.
pub const overhead_bytes_max = trees_max * (literal_table_max + command_table_max + distance_table_max) * @sizeOf(Entry) + @sizeOf(Maps);

pub const Options = struct {
    /// Largest decoded size.
    max_output_bytes: u64 = 64 * 1024 * 1024,
    /// Largest ratio of output to compressed input, or 0 for no limit. The
    /// default is just below the best ratio of DEFLATE.
    max_expansion: u32 = 1000,
    /// Output up to this size may have any ratio.
    expansion_floor_bytes: u64 = 1024 * 1024,
    /// Largest accepted window, as its base-2 logarithm.
    max_window_bits: u5 = window_bits_max,
    trailing_data: enum {
        /// Require the input to end with the stream.
        reject,
        /// Leave `input` at the first byte after the stream.
        leave,
    } = .reject,
};

pub const Error = error{
    /// The output would exceed `Options.max_output_bytes`.
    OutputLimitExceeded,
    /// The output exceeds `Options.max_expansion`.
    ExpansionLimitExceeded,
    /// The stream needs a window above `Options.max_window_bits`.
    WindowLimitExceeded,
    /// The stream uses the "large window" extension, which is not part of
    /// RFC 7932 or the `br` content coding.
    LargeWindowUnsupported,
    /// The input ended inside the stream.
    Truncated,
    /// The stream violates RFC 7932.
    Corrupt,
    /// Input follows the end of the stream.
    TrailingData,
    OutOfMemory,
    /// `input` failed; see its own diagnostics.
    ReadFailed,
};

const window_gap = 16;
/// Decoded bytes per pass, so that a small part of the window stays in cache
/// between decoding and delivery.
const chunk_bytes = 64 * 1024;
const ring_bytes_min = 1024;

const root_bits = 8;
const trees_max = 256;
// Largest two-level tables for complete codes of up to 15 bits with an 8-bit
// first level, by alphabet size.
const block_count_table_max = 396; // 26 symbols
const literal_table_max = 632; // 256, and 258 for block types
const context_map_table_max = 646; // 272
const distance_table_max = 920; // 544; at most 520 are used
const command_table_max = 1080; // 704
const symbols_max = tables.commands.len;

/// Prefix code table entry. In the first level, `bits` above `root_bits` means
/// that `value` is the start of a second-level table indexed by the next
/// `bits - root_bits` bits.
const Entry = packed struct(u32) { value: u16, bits: u8, _: u8 = 0 };

/// Tables of one meta-block that have a fixed size.
const Maps = struct {
    block_type_code: [3][literal_table_max]Entry,
    block_count_code: [3][block_count_table_max]Entry,
    context_map_code: [context_map_table_max]Entry,
    context_modes: [trees_max]u2,
    /// Whether all 64 contexts of a literal block type share one code.
    single_code: [trees_max]bool,
    literal_map: [trees_max * 64]u8,
    distance_map: [trees_max * 4]u8,
    /// Start of each code in `Decompress.codes`.
    literal_codes: [trees_max]u32,
    command_codes: [trees_max]u32,
    distance_codes: [trees_max]u32,
    /// Distances of the symbols above the 16 that use recent distances.
    distance_ranges: [distance_symbols_max]DistanceRange,
};

const distance_symbols_max = 16 + (15 << 3) + (48 << 3);
/// `base` plus `extra` bits shifted by the number of postfix bits.
const DistanceRange = struct { base: u32, extra: u5 };

/// Index into the recent distances and offset for symbols 0 to 15.
const recent_distances = [16]struct { u2, i8 }{
    .{ 0, 0 },  .{ 1, 0 }, .{ 2, 0 },  .{ 3, 0 },
    .{ 0, -1 }, .{ 0, 1 }, .{ 0, -2 }, .{ 0, 2 },
    .{ 0, -3 }, .{ 0, 3 }, .{ 1, -1 }, .{ 1, 1 },
    .{ 1, -2 }, .{ 1, 2 }, .{ 1, -3 }, .{ 1, 3 },
};

const BlockKind = enum(u2) { literal, command, distance };

/// Current block of one kind.
const Block = struct {
    types: u16 = 1,
    /// Elements left in the current block.
    left: u32 = 0,
    current: u8 = 0,
    previous: u8 = 1,
};

/// Compressed input is read ahead only within `input`'s buffer, and whole
/// unused bytes are given back. `fast` skips availability checks: its caller
/// guarantees `fast_reserve` buffered bytes before each group of at most three
/// refills.
fn BitReader(comptime fast: bool) type {
    return struct {
        /// Unread bits, lowest first. Bits at `count` and above are zero in the
        /// slow reader and may repeat upcoming input in the fast one.
        bits: u64,
        count: u32,
        input: *Reader,
        /// The buffer of `input` and the next byte in it, for `fast` only.
        buffer: []const u8,
        seek: usize,

        const Self = @This();

        fn init(d: *const Decompress) Self {
            return .{
                .bits = d.bits,
                .count = d.bit_count,
                .input = d.input,
                .buffer = d.input.buffer[0..d.input.end],
                .seek = d.input.seek,
            };
        }

        fn save(self: *Self, d: *Decompress) void {
            if (fast) {
                self.seek -= self.count >> 3;
                self.count &= 7;
                self.bits &= (@as(u64, 1) << @intCast(self.count)) - 1;
                d.consumed += self.seek - self.input.seek;
                self.input.seek = self.seek;
            }
            // The slow reader has fewer than 8 bits left, except after an
            // error, which ends decoding.
            d.bits = @truncate(self.bits);
            d.bit_count = @truncate(self.count);
        }

        inline fn reserved(self: *const Self) bool {
            return !fast or self.buffer.len - self.seek >= fast_reserve;
        }

        /// Makes at least 56 bits available to the fast reader.
        inline fn refill(self: *Self) void {
            if (!fast) return;
            const next = std.mem.readInt(u64, self.buffer[self.seek..][0..8], .little);
            self.bits |= next << @intCast(self.count);
            self.seek += (63 - self.count) >> 3;
            self.count |= 56;
        }

        fn addByte(self: *Self, d: *Decompress) Error!void {
            comptime assert(!fast);
            const byte = self.input.takeByte() catch |err| return inputError(err);
            self.bits |= @as(u64, byte) << @intCast(self.count);
            self.count += 8;
            d.consumed += 1;
        }

        inline fn drop(self: *Self, n: u32) void {
            self.bits >>= @intCast(n);
            self.count -= n;
        }

        inline fn take(self: *Self, d: *Decompress, n: u5) Error!u32 {
            if (!fast) while (self.count < n) try self.addByte(d);
            const value: u32 = @truncate(self.bits & ((@as(u64, 1) << n) - 1));
            self.drop(n);
            return value;
        }

        /// Reads one symbol of at most 15 bits. The slow reader never needs
        /// more input than the symbol itself.
        inline fn symbol(self: *Self, d: *Decompress, code: [*]const Entry) Error!u16 {
            while (true) {
                var entry = code[@as(u8, @truncate(self.bits))];
                var used: u32 = entry.bits;
                if (used > root_bits) {
                    if (fast or self.count > root_bits) {
                        const index = (self.bits >> root_bits) & ((@as(u64, 1) << @intCast(used - root_bits)) - 1);
                        entry = code[entry.value + @as(usize, @intCast(index))];
                        used = root_bits + @as(u32, entry.bits);
                    }
                }
                if (fast or used <= self.count) {
                    self.drop(used);
                    return entry.value;
                }
                if (!fast) try self.addByte(d);
            }
        }
    };
}

const fast_reserve = 32;
/// Input that covers any prefix code description, and the refills after it.
const code_description_bytes_max = 1024;
/// Input that covers any single step of a meta-block body.
const step_bytes_max = 16;

fn inputError(err: Reader.Error) Error {
    return switch (err) {
        error.EndOfStream => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
}

pub const Decompress = struct {
    /// Decoded output. Reports every failure as `ReadFailed`, with the cause in
    /// `err`. Must not move while in use.
    reader: Reader,
    input: *Reader,
    gpa: Allocator,
    options: Options,
    /// Cause of the last `ReadFailed`. The stream cannot be continued.
    err: ?Error = null,
    /// Compressed bytes used so far.
    consumed: u64 = 0,
    /// Bytes decoded so far, including any not delivered yet.
    produced: u64 = 0,

    state: State = .stream_header,
    bits: u8 = 0,
    bit_count: u3 = 0,

    window_bits: u5 = 0,
    /// Output history. Its length is a power of two, and equals the window once
    /// the output is longer than the ring.
    ring: []u8 = &.{},
    /// Next byte to write, or the ring length before wrapping to 0.
    position: usize = 0,
    /// Next byte to deliver. Undelivered bytes never wrap.
    delivered: usize = 0,

    last_meta_block: bool = false,
    /// Bytes left in the meta-block, not counting the pending parts below.
    remaining: u32 = 0,
    maps: ?*Maps = null,
    codes: []Entry = &.{},
    blocks: [3]Block = undefined,
    distance_postfix_bits: u2 = 0,
    /// Last four distances, most recent first.
    distances: [4]u32 = .{ 4, 11, 15, 16 },

    step: Step = .command,
    insert_left: u32 = 0,
    copy_left: u32 = 0,
    copy_distance: u32 = 0,
    /// The next copy uses `distances[0]`, which leaves the list as it is.
    repeat_distance: bool = false,
    distance_context: u2 = 0,
    word: [tables.transformed_len_max]u8 = undefined,
    word_start: u8 = 0,
    word_end: u8 = 0,

    const State = enum { stream_header, meta_block_header, stored, compressed, trailer, end, failed };
    const Step = enum { command, literals, distance, copy, word };

    /// `input` needs a buffer; one of a few KiB is much faster than a tiny one.
    /// Reads from `reader` block on `input` only when no decoded bytes are
    /// ready. `buffer` becomes the buffer of `reader` and may be empty when the
    /// caller only streams or reads into its own slices. Call `deinit` when done.
    pub fn init(input: *Reader, gpa: Allocator, buffer: []u8, options: Options) Decompress {
        return .{
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 },
            .input = input,
            .gpa = gpa,
            .options = options,
        };
    }

    pub fn deinit(self: *Decompress) void {
        self.gpa.free(self.ring);
        self.gpa.free(self.codes);
        if (self.maps) |maps| self.gpa.destroy(maps);
        self.* = undefined;
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Decompress = @alignCast(@fieldParentPtr("reader", r));
        if (limit == .nothing) return 0;
        while (self.delivered == self.position) {
            switch (self.state) {
                .end => return error.EndOfStream,
                .failed => return error.ReadFailed,
                else => self.advance() catch |err| {
                    self.err = err;
                    self.state = .failed;
                    self.delivered = self.position;
                    return error.ReadFailed;
                },
            }
        }
        const n = try w.write(limit.slice(self.ring[self.delivered..self.position]));
        self.delivered += n;
        return n;
    }

    /// Takes one decoding step. The only caller of `decode`, so that no output
    /// of any kind is delivered before the limits are checked.
    fn advance(self: *Decompress) Error!void {
        try self.decode();
        try self.checkLimits();
    }

    /// Decodes until there is output or the state changes. All earlier output
    /// has been delivered, so waiting for input here holds nothing back.
    fn decode(self: *Decompress) Error!void {
        assert(self.delivered == self.position);
        switch (self.state) {
            .stream_header => try self.readStreamHeader(),
            .meta_block_header => try self.readMetaBlockHeader(),
            .stored => {
                const stop = self.nextStop();
                if (self.input.bufferedLen() == 0) self.input.fill(1) catch |err| return inputError(err);
                const source = self.input.buffered();
                const n = @min(source.len, self.remaining, stop - self.position);
                @memcpy(self.ring[self.position..][0..n], source[0..n]);
                self.input.toss(n);
                self.consumed += n;
                self.position += n;
                self.produced += n;
                self.remaining -= @intCast(n);
                if (self.remaining == 0) self.finishMetaBlock();
            },
            .compressed => {
                const stop = self.nextStop();
                while (self.position != stop and !self.bodyDone()) {
                    const buffered = self.input.bufferedLen();
                    if (buffered >= 2 * fast_reserve) {
                        try self.decodeBody(true, stop);
                    } else {
                        if (buffered < step_bytes_max and self.position != self.delivered) break;
                        try self.decodeBody(false, stop);
                    }
                }
                if (self.bodyDone()) self.finishMetaBlock();
            },
            .trailer => {
                // The rest of the last byte is zero.
                if (self.bits != 0) return error.Corrupt;
                self.bit_count = 0;
                if (self.options.trailing_data == .reject) {
                    if (self.input.fill(1)) return error.TrailingData else |err| switch (err) {
                        error.EndOfStream => {},
                        error.ReadFailed => |e| return e,
                    }
                }
                self.state = .end;
            },
            .end, .failed => unreachable, // handled by `stream`
        }
    }

    fn checkLimits(self: *const Decompress) Error!void {
        if (self.produced > self.options.max_output_bytes) return error.OutputLimitExceeded;
        const ratio = self.options.max_expansion;
        if (ratio == 0 or self.produced <= self.options.expansion_floor_bytes) return;
        if (self.produced > self.consumed *| ratio) return error.ExpansionLimitExceeded;
    }

    /// Wraps the ring when it is full and returns where to pause decoding.
    fn nextStop(self: *Decompress) usize {
        if (self.position == self.ring.len) {
            // A smaller ring holds all output of this meta-block.
            assert(self.ring.len == self.windowBytes());
            self.position = 0;
            self.delivered = 0;
        }
        return @min(self.ring.len, self.position + chunk_bytes);
    }

    fn windowBytes(self: *const Decompress) usize {
        return @as(usize, 1) << self.window_bits;
    }

    fn bodyDone(self: *const Decompress) bool {
        return self.remaining == 0 and self.step == .command;
    }

    fn finishMetaBlock(self: *Decompress) void {
        self.state = if (self.last_meta_block) .trailer else .meta_block_header;
    }

    fn readStreamHeader(self: *Decompress) Error!void {
        var br: BitReader(false) = .init(self);
        self.window_bits = blk: {
            if (try br.take(self, 1) == 0) break :blk 16;
            const high = try br.take(self, 3);
            if (high != 0) break :blk @intCast(17 + high);
            const low = try br.take(self, 3);
            if (low == 1) return error.LargeWindowUnsupported;
            break :blk if (low == 0) 17 else @intCast(8 + low);
        };
        br.save(self);
        if (self.window_bits > self.options.max_window_bits) return error.WindowLimitExceeded;
        self.state = .meta_block_header;
    }

    fn readMetaBlockHeader(self: *Decompress) Error!void {
        var br: BitReader(false) = .init(self);
        self.last_meta_block = try br.take(self, 1) != 0;
        if (self.last_meta_block and try br.take(self, 1) != 0) {
            try self.alignToByte(&br);
            self.state = .trailer;
            return;
        }
        const nibbles = 4 + try br.take(self, 2);
        if (nibbles == 7) return self.skipMetadata(&br);
        var len: u32 = 0;
        for (0..nibbles) |i| {
            const nibble = try br.take(self, 4);
            if (i >= 4 and i + 1 == nibbles and nibble == 0) return error.Corrupt;
            len |= nibble << @intCast(4 * i);
        }
        len += 1;
        const stored = !self.last_meta_block and try br.take(self, 1) != 0;
        if (stored) try self.alignToByte(&br);

        if (len > self.options.max_output_bytes -| self.produced) return error.OutputLimitExceeded;
        self.remaining = len;
        if (!stored) try self.readCodes(&br);
        br.save(self);
        try self.growRing(len);
        self.state = if (stored) .stored else .compressed;
    }

    fn alignToByte(self: *Decompress, br: *BitReader(false)) Error!void {
        assert(br.count < 8);
        if (br.bits != 0) return error.Corrupt;
        br.count = 0;
        br.save(self);
    }

    fn skipMetadata(self: *Decompress, br: *BitReader(false)) Error!void {
        if (try br.take(self, 1) != 0) return error.Corrupt;
        const size_bytes = try br.take(self, 2);
        var len: u32 = 0;
        for (0..size_bytes) |i| {
            const byte = try br.take(self, 8);
            if (i != 0 and i + 1 == size_bytes and byte == 0) return error.Corrupt;
            len |= byte << @intCast(8 * i);
        }
        if (size_bytes != 0) len += 1;
        try self.alignToByte(br);
        self.input.discardAll(len) catch |err| return inputError(err);
        self.consumed += len;
        if (self.last_meta_block) self.state = .trailer;
    }

    /// Makes the ring hold the next `len` bytes of output together with all
    /// earlier output, or the whole window.
    fn growRing(self: *Decompress, len: u32) Error!void {
        const window = self.windowBytes();
        if (self.ring.len == window) return;
        const needed = self.produced + len;
        const size: usize = if (needed >= window) window else @max(ring_bytes_min, std.math.ceilPowerOfTwoAssert(usize, @intCast(needed)));
        if (size <= self.ring.len) return;
        // The ring has not wrapped yet, so its content starts at 0.
        assert(self.position == self.produced);
        const ring = try self.gpa.alloc(u8, size);
        // The two bytes before the output count as zero.
        ring[size - 2 ..][0..2].* = .{ 0, 0 };
        @memcpy(ring[0..self.position], self.ring[0..self.position]);
        self.gpa.free(self.ring);
        self.ring = ring;
    }

    /// Reads the block, context and prefix code descriptions of a compressed
    /// meta-block.
    fn readCodes(self: *Decompress, br: *BitReader(false)) Error!void {
        const maps = self.maps orelse blk: {
            self.maps = try self.gpa.create(Maps);
            break :blk self.maps.?;
        };
        for (&self.blocks, 0..) |*block, kind| {
            block.* = .{ .types = @intCast(try self.readCount(br)) };
            if (block.types == 1) {
                // No meta-block has more elements of one kind.
                block.left = 1 << 24;
                continue;
            }
            _ = try self.readCode(br, block.types + 2, &maps.block_type_code[kind]);
            _ = try self.readCode(br, tables.block_count.len, &maps.block_count_code[kind]);
            block.left = try readBlockCount(false, self, br, &maps.block_count_code[kind]);
        }
        const literal, const command, const distance_block = self.blocks;

        const postfix_bits: u2 = @intCast(try br.take(self, 2));
        const direct = try br.take(self, 4) << postfix_bits;
        self.distance_postfix_bits = postfix_bits;
        for (maps.context_modes[0..literal.types]) |*mode| mode.* = @intCast(try br.take(self, 2));

        const literal_map = maps.literal_map[0 .. @as(usize, literal.types) * 64];
        const literal_trees = try self.readContextMap(br, literal_map);
        for (maps.single_code[0..literal.types], 0..) |*single, i| {
            const contexts = literal_map[i * 64 ..][0..64];
            single.* = std.mem.allEqual(u8, contexts, contexts[0]);
        }
        const distance_map = maps.distance_map[0 .. @as(usize, distance_block.types) * 4];
        const distance_trees = try self.readContextMap(br, distance_map);

        const capacity = literal_trees * literal_table_max +
            @as(usize, command.types) * command_table_max + distance_trees * distance_table_max;
        if (self.codes.len < capacity) {
            self.gpa.free(self.codes);
            self.codes = &.{};
            self.codes = try self.gpa.alloc(Entry, capacity);
        }
        const distance_symbols = 16 + direct + (@as(u32, 48) << postfix_bits);
        for (maps.distance_ranges[16..distance_symbols], 1..) |*range, n| {
            const distance: u32 = @intCast(n);
            range.* = if (distance <= direct) .{ .base = distance, .extra = 0 } else blk: {
                const code = distance - 1 - direct;
                const extra: u5 = @intCast(1 + (code >> (@as(u5, postfix_bits) + 1)));
                const half = (code >> postfix_bits) & 1;
                const postfix = code & ((@as(u32, 1) << postfix_bits) - 1);
                break :blk .{ .base = ((((2 + half) << extra) - 4) << postfix_bits) + postfix + direct + 1, .extra = extra };
            };
        }
        var start: usize = 0;
        for (maps.literal_codes[0..literal_trees]) |*code| {
            code.* = @intCast(start);
            start += try self.readCode(br, 256, self.codes[start..][0..literal_table_max]);
        }
        for (maps.command_codes[0..command.types]) |*code| {
            code.* = @intCast(start);
            start += try self.readCode(br, tables.commands.len, self.codes[start..][0..command_table_max]);
        }
        for (maps.distance_codes[0..distance_trees]) |*code| {
            code.* = @intCast(start);
            start += try self.readCode(br, distance_symbols, self.codes[start..][0..distance_table_max]);
        }
        self.step = .command;
    }

    /// Reads a number of block types or prefix codes, 1 to 256.
    fn readCount(self: *Decompress, br: *BitReader(false)) Error!usize {
        if (try br.take(self, 1) == 0) return 1;
        const bits: u5 = @intCast(try br.take(self, 3));
        return (@as(usize, 1) << bits) + try br.take(self, bits) + 1;
    }

    /// Fills `map` and returns the number of prefix codes it refers to.
    fn readContextMap(self: *Decompress, br: *BitReader(false), map: []u8) Error!usize {
        const trees = try self.readCount(br);
        if (trees == 1) {
            @memset(map, 0);
            return 1;
        }
        const run_bits_max: u32 = if (try br.take(self, 1) != 0) 1 + try br.take(self, 4) else 0;
        const code = &self.maps.?.context_map_code;
        _ = try self.readCode(br, trees + run_bits_max, code);
        var i: usize = 0;
        while (i < map.len) {
            const symbol = try br.symbol(self, code);
            if (symbol == 0 or symbol > run_bits_max) {
                map[i] = @intCast(if (symbol == 0) 0 else symbol - run_bits_max);
                i += 1;
                continue;
            }
            const run = (@as(usize, 1) << @intCast(symbol)) + try br.take(self, @intCast(symbol));
            if (run > map.len - i) return error.Corrupt;
            @memset(map[i..][0..run], 0);
            i += run;
        }
        if (try br.take(self, 1) != 0) {
            // Inverse move-to-front. Every value stays below `trees`.
            var order: [trees_max]u8 = undefined;
            for (&order, 0..) |*value, n| value.* = @intCast(n);
            for (map) |*entry| {
                const index = entry.*;
                const value = order[index];
                entry.* = value;
                @memmove(order[1..][0..index], order[0..index]);
                order[0] = value;
            }
        }
        return trees;
    }

    /// Reads one prefix code description into `table` and returns the number of
    /// entries used.
    fn readCode(self: *Decompress, br: *BitReader(false), symbols: usize, table: []Entry) Error!usize {
        if (self.input.bufferedLen() < code_description_bytes_max) return readCodeWith(false, self, br, symbols, table);
        br.save(self);
        var fast: BitReader(true) = .init(self);
        const len = try readCodeWith(true, self, &fast, symbols, table);
        fast.save(self);
        br.* = .init(self);
        return len;
    }

    /// Decodes a part of a compressed meta-block: until `stop`, the end of the
    /// meta-block, or with `fast` until little input is buffered. The slow
    /// version returns after each step.
    fn decodeBody(self: *Decompress, comptime fast: bool, stop: usize) Error!void {
        const maps: *const Maps = self.maps.?;
        const codes = self.codes.ptr;
        const ring = self.ring;
        const mask = ring.len - 1;
        const distance_limit = self.windowBytes() - window_gap;
        const start = self.position;
        const before = self.produced - start;
        var position = start;
        var br: BitReader(fast) = .init(self);
        defer {
            br.save(self);
            self.position = position;
            self.produced += position - start;
        }

        step: switch (self.step) {
            .command => {
                if (self.remaining == 0 or !br.reserved()) return;
                br.refill();
                const block = &self.blocks[@backingInt(BlockKind.command)];
                if (block.left == 0) {
                    try switchBlock(fast, self, &br, .command);
                    br.refill();
                }
                block.left -= 1;
                const command = &tables.commands[try br.symbol(self, codes + maps.command_codes[block.current])];
                const insert = command.insert.base + try br.take(self, command.insert.extra);
                br.refill();
                self.copy_left = command.copy.base + try br.take(self, command.copy.extra);
                self.repeat_distance = command.implicit_distance;
                self.distance_context = command.distance_context;
                if (insert > self.remaining) return error.Corrupt;
                self.remaining -= insert;
                self.insert_left = insert;
                self.step = .literals;
                if (fast) continue :step .literals;
            },
            .literals => {
                while (self.insert_left != 0) {
                    if (position == stop or !br.reserved()) return;
                    br.refill();
                    const block = &self.blocks[@backingInt(BlockKind.literal)];
                    if (block.left == 0) try switchBlock(fast, self, &br, .literal);
                    const run: u32 = @intCast(@min(self.insert_left, block.left, if (fast) stop - position else 1));
                    const contexts = maps.literal_map[@as(usize, block.current) * 64 ..][0..64];
                    const done = if (maps.single_code[block.current])
                        try literalRun(fast, self, &br, codes + maps.literal_codes[contexts[0]], ring[position..][0..run])
                    else
                        try self.contextLiteralRun(fast, &br, contexts, maps.context_modes[block.current], position, run);
                    position += done;
                    block.left -= done;
                    self.insert_left -= done;
                    if (!fast and self.insert_left != 0) return;
                }
                // The copy of the last command is not used when the literals
                // complete the meta-block.
                self.step = if (self.remaining == 0) .command else .distance;
                if (fast) continue :step self.step;
            },
            .distance => {
                if (!br.reserved()) return;
                const distance = if (self.repeat_distance) self.distances[0] else try self.readDistance(fast, &br);
                const reach = @min(before + position, distance_limit);
                if (distance <= reach) {
                    if (self.copy_left > self.remaining) return error.Corrupt;
                    self.remaining -= self.copy_left;
                    self.copy_distance = distance;
                    // References to the dictionary do not enter the list.
                    if (!self.repeat_distance) {
                        const recent = self.distances;
                        self.distances = .{ distance, recent[0], recent[1], recent[2] };
                    }
                    self.step = .copy;
                } else {
                    const word_id = distance - @as(u32, @intCast(reach)) - 1;
                    const direct = stop - position >= self.word.len;
                    const out = if (direct) ring[position..][0..tables.transformed_len_max] else &self.word;
                    const len = tables.word(out, self.copy_left, word_id) orelse return error.Corrupt;
                    if (len > self.remaining) return error.Corrupt;
                    self.remaining -= @intCast(len);
                    if (direct) {
                        position += len;
                        self.step = .command;
                        if (fast) continue :step .command;
                        return;
                    }
                    self.word_start = 0;
                    self.word_end = @intCast(len);
                    self.step = .word;
                }
                if (fast) continue :step self.step;
            },
            .copy => {
                const n = @min(self.copy_left, stop - position);
                copyMatch(ring, mask, position, self.copy_distance, n);
                position += n;
                self.copy_left -= @intCast(n);
                if (self.copy_left != 0) return;
                self.step = .command;
                if (fast) continue :step .command;
            },
            .word => {
                const rest = self.word[self.word_start..self.word_end];
                const n = @min(rest.len, stop - position);
                @memcpy(ring[position..][0..n], rest[0..n]);
                position += n;
                self.word_start += @intCast(n);
                if (self.word_start != self.word_end) return;
                self.step = .command;
                if (fast) continue :step .command;
            },
        }
    }

    inline fn contextLiteralRun(
        self: *Decompress,
        comptime fast: bool,
        br: *BitReader(fast),
        contexts: *const [64]u8,
        mode: u2,
        position: usize,
        run: u32,
    ) Error!u32 {
        const maps: *const Maps = self.maps.?;
        const codes = self.codes.ptr;
        const lookup = &tables.literal_context[mode];
        const mask = self.ring.len - 1;
        var p1 = self.ring[(position -% 1) & mask];
        var p2 = self.ring[(position -% 2) & mask];
        for (self.ring[position..][0..run], 0..) |*out, i| {
            if (br.count < 15) {
                if (!br.reserved()) return @intCast(i);
                br.refill();
            }
            const context = lookup[0][p1] | lookup[1][p2];
            const literal: u8 = @truncate(try br.symbol(self, codes + maps.literal_codes[contexts[context & 63]]));
            out.* = literal;
            p2 = p1;
            p1 = literal;
        }
        return run;
    }

    /// Reads a distance (RFC 7932 section 4) and sets `repeat_distance`.
    inline fn readDistance(self: *Decompress, comptime fast: bool, br: *BitReader(fast)) Error!u32 {
        const maps: *const Maps = self.maps.?;
        br.refill();
        const block = &self.blocks[@backingInt(BlockKind.distance)];
        if (block.left == 0) {
            try switchBlock(fast, self, br, .distance);
            br.refill();
        }
        block.left -= 1;
        const tree = maps.distance_map[@as(usize, block.current) * 4 + self.distance_context];
        const symbol: u32 = try br.symbol(self, self.codes.ptr + maps.distance_codes[tree]);
        const recent = &self.distances;
        const distance = if (symbol >= 16) blk: {
            const code = maps.distance_ranges[symbol];
            break :blk code.base + (try br.take(self, code.extra) << self.distance_postfix_bits);
        } else if (symbol == 0) {
            self.repeat_distance = true;
            return recent[0];
        } else blk: {
            const index, const offset = recent_distances[symbol];
            const distance = @as(i32, @intCast(recent[index])) + offset;
            if (distance <= 0) return error.Corrupt;
            break :blk @as(u32, @intCast(distance));
        };
        self.repeat_distance = false;
        return distance;
    }
};

/// Starts the next block of `kind`.
fn switchBlock(comptime fast: bool, d: *Decompress, br: *BitReader(fast), comptime kind: BlockKind) Error!void {
    @branchHint(.unlikely);
    const block = &d.blocks[@backingInt(kind)];
    // Only a stream with more elements than output bytes gets here with one type.
    if (block.types == 1) return error.Corrupt;
    const maps: *const Maps = d.maps.?;
    const symbol = try br.symbol(d, &maps.block_type_code[@backingInt(kind)]);
    const next: u8 = switch (symbol) {
        0 => block.previous,
        1 => if (@as(u16, block.current) + 1 == block.types) 0 else block.current + 1,
        else => @intCast(symbol - 2),
    };
    block.previous = block.current;
    block.current = next;
    block.left = try readBlockCount(fast, d, br, &maps.block_count_code[@backingInt(kind)]);
}

fn readBlockCount(comptime fast: bool, d: *Decompress, br: *BitReader(fast), code: [*]const Entry) Error!u32 {
    const range = tables.block_count[try br.symbol(d, code)];
    return range.base + try br.take(d, range.extra);
}

/// Decodes literals that share one prefix code. Returns early when little
/// input is buffered.
inline fn literalRun(comptime fast: bool, d: *Decompress, br: *BitReader(fast), code: [*]const Entry, out: []u8) Error!u32 {
    var i: usize = 0;
    if (fast) while (out.len - i >= 3) : (i += 3) {
        if (!br.reserved()) return @intCast(i);
        br.refill();
        inline for (0..3) |k| out[i + k] = @truncate(try br.symbol(d, code));
    };
    while (i < out.len) : (i += 1) {
        if (!br.reserved()) return @intCast(i);
        br.refill();
        out[i] = @truncate(try br.symbol(d, code));
    }
    return @intCast(i);
}

/// Copies `len` bytes from `distance` before `position` in the ring. The
/// destination does not wrap. The bytes just after it may be overwritten: they
/// are more than the largest distance back, or were never written.
inline fn copyMatch(ring: []u8, mask: usize, position: usize, distance: usize, len: usize) void {
    const source = (position -% distance) & mask;
    if (source < position) {
        if (distance >= window_gap and position + len + window_gap <= ring.len) {
            // Most copies fit in the first block.
            var i: usize = 0;
            while (true) {
                ring[position + i ..][0..window_gap].* = ring[source + i ..][0..window_gap].*;
                i += window_gap;
                if (i >= len) break;
            }
            return;
        }
    }
    copyMatchSlow(ring, mask, position, distance, len);
}

/// `copyMatch` for short distances and copies at the ends of the ring.
fn copyMatchSlow(ring: []u8, mask: usize, position: usize, distance: usize, len: usize) void {
    const source = (position -% distance) & mask;
    if (source < position) {
        if (distance == 1) return @memset(ring[position..][0..len], ring[source]);
        // Each pass can repeat everything copied so far.
        var done: usize = 0;
        while (done < len) {
            const n = @min(len - done, distance + done);
            @memcpy(ring[position + done ..][0..n], ring[source..][0..n]);
            done += n;
        }
        return;
    }
    // The source is at the end of the previous lap and may continue at 0.
    const tail = @min(len, ring.len - source);
    if (position + tail <= source) {
        @memcpy(ring[position..][0..tail], ring[source..][0..tail]);
    } else {
        for (0..tail) |i| ring[position + i] = ring[source + i];
    }
    if (tail != len) copyMatchSlow(ring, mask, position + tail, distance, len - tail);
}

/// The fixed code for the lengths of the code length code, by the next 4 bits.
const length_length_code = [16]struct { u3, u3 }{
    .{ 2, 0 }, .{ 2, 4 }, .{ 2, 3 }, .{ 3, 2 }, .{ 2, 0 }, .{ 2, 4 }, .{ 2, 3 }, .{ 4, 1 },
    .{ 2, 0 }, .{ 2, 4 }, .{ 2, 3 }, .{ 3, 2 }, .{ 2, 0 }, .{ 2, 4 }, .{ 2, 3 }, .{ 4, 5 },
};
const length_order = [18]u5{ 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
const length_root_bits = 5;

/// See `Decompress.readCode`. RFC 7932 sections 3.4 and 3.5.
fn readCodeWith(comptime fast: bool, d: *Decompress, br: *BitReader(fast), symbols: usize, table: []Entry) Error!usize {
    assert(symbols >= 2 and symbols <= symbols_max);
    br.refill();
    var counts: [16]u16 = @splat(0);
    var sorted: [symbols_max]u16 = undefined;
    const skip = try br.take(d, 2);
    if (skip == 1) {
        const n = 1 + try br.take(d, 2);
        const symbol_bits: u5 = @intCast(@bitSizeOf(usize) - @clz(symbols - 1));
        const list = sorted[0..n];
        for (list, 0..) |*symbol, i| {
            br.refill();
            const value: u16 = @intCast(try br.take(d, symbol_bits));
            if (value >= symbols or std.mem.findScalar(u16, list[0..i], value) != null) return error.Corrupt;
            symbol.* = value;
        }
        // Symbols of equal code length are assigned in increasing order.
        var equal = list;
        switch (n) {
            1 => {
                @memset(table[0 .. 1 << root_bits], .{ .value = list[0], .bits = 0 });
                return 1 << root_bits;
            },
            2 => counts[1] = 2,
            3 => {
                counts[1..3].* = .{ 1, 2 };
                equal = list[1..];
            },
            else => if (try br.take(d, 1) == 0) {
                counts[2] = 4;
            } else {
                counts[1..4].* = .{ 1, 1, 2 };
                equal = list[2..];
            },
        }
        std.mem.sortUnstable(u16, equal, {}, std.sort.asc(u16));
        return buildTable(root_bits, table, list, &counts);
    }

    var length_table: [1 << length_root_bits]Entry = undefined;
    {
        var lengths: [length_order.len]u4 = @splat(0);
        var space: i32 = 1 << length_root_bits;
        var used: u32 = 0;
        var last: u16 = 0;
        for (length_order[skip..]) |symbol| {
            br.refill();
            const length = while (true) {
                const bits, const length = length_length_code[@as(u4, @truncate(br.bits))];
                if (fast or bits <= br.count) {
                    br.drop(bits);
                    break length;
                }
                if (!fast) try br.addByte(d);
            } else unreachable;
            lengths[symbol] = length;
            if (length == 0) continue;
            counts[length] += 1;
            used += 1;
            last = symbol;
            space -= @as(i32, 1 << length_root_bits) >> length;
            if (space <= 0) break;
        }
        if (used == 1) {
            length_table = @splat(.{ .value = last, .bits = 0 });
        } else {
            if (space != 0) return error.Corrupt;
            _ = sortSymbols(&lengths, &counts, &sorted);
            _ = try buildTable(length_root_bits, &length_table, sorted[0..used], &counts);
        }
        counts = @splat(0);
    }

    var lengths: [symbols_max]u4 = undefined;
    var space: i32 = 1 << 15;
    var symbol: usize = 0;
    var previous: u4 = 8;
    var repeat: u32 = 0;
    var repeat_length: u4 = 0;
    while (symbol < symbols and space > 0) {
        br.refill();
        const code = while (true) {
            const entry = length_table[@as(u5, @truncate(br.bits))];
            if (fast or entry.bits <= br.count) {
                br.drop(entry.bits);
                break entry.value;
            }
            if (!fast) try br.addByte(d);
        } else unreachable;
        if (code < 16) {
            const length: u4 = @intCast(code);
            lengths[symbol] = length;
            symbol += 1;
            repeat = 0;
            if (length != 0) {
                previous = length;
                counts[length] += 1;
                space -= @as(i32, 1 << 15) >> length;
            }
            continue;
        }
        // 16 repeats the previous nonzero length and 17 repeats zero. A run of
        // the same kind extends the one before it.
        const extra_bits: u5 = @intCast(code - 14);
        const length = if (code == 16) previous else 0;
        if (repeat_length != length) {
            repeat = 0;
            repeat_length = length;
        }
        const old = repeat;
        if (repeat != 0) repeat = (repeat - 2) << extra_bits;
        repeat += 3 + try br.take(d, extra_bits);
        const run = repeat - old;
        if (run > symbols - symbol) return error.Corrupt;
        @memset(lengths[symbol..][0..run], length);
        symbol += run;
        if (length != 0) {
            counts[length] += @intCast(run);
            space -= @as(i32, @intCast(run)) << (15 - length);
        }
    }
    if (space != 0) return error.Corrupt;
    const used = sortSymbols(lengths[0..symbol], &counts, &sorted);
    return buildTable(root_bits, table, sorted[0..used], &counts);
}

/// Lists the symbols with a nonzero length by length, then by value.
fn sortSymbols(lengths: []const u4, counts: *const [16]u16, sorted: *[symbols_max]u16) usize {
    var next: [16]u16 = undefined;
    var total: u16 = 0;
    for (next[1..], counts[1..]) |*start, count| {
        start.* = total;
        total += count;
    }
    for (lengths, 0..) |length, symbol| {
        if (length == 0) continue;
        sorted[next[length]] = @intCast(symbol);
        next[length] += 1;
    }
    return total;
}

/// Builds the lookup table of a complete canonical code with at least two
/// symbols. Bits are read from the stream lowest first, so codes are reversed.
fn buildTable(comptime root: comptime_int, table: []Entry, sorted: []const u16, counts: *const [16]u16) Error!usize {
    var left = counts.*;
    var size: usize = 1 << root;
    var code: u32 = 0;
    var next: usize = 0;
    var prefix: usize = std.math.maxInt(usize);
    var sub_start: usize = 0;
    var sub_size: usize = 0;
    for (1..16) |length| {
        for (0..counts[length]) |_| {
            const reversed: usize = @bitReverse(@as(u16, @truncate(code))) >> @intCast(16 - length);
            const symbol = sorted[next];
            next += 1;
            code += 1;
            if (length <= root) {
                var i = reversed;
                while (i < 1 << root) : (i += @as(usize, 1) << @intCast(length)) {
                    table[i] = .{ .value = symbol, .bits = @intCast(length) };
                }
                continue;
            }
            const low = reversed & ((1 << root) - 1);
            if (low != prefix) {
                // Size the second level for the longest code with this prefix.
                prefix = low;
                var longest = length;
                var open = @as(i32, 1) << @intCast(length - root);
                while (longest < 15) : (longest += 1) {
                    open -= left[longest];
                    if (open <= 0) break;
                    open <<= 1;
                }
                sub_start = size;
                sub_size = @as(usize, 1) << @intCast(longest - root);
                size += sub_size;
                if (size > table.len) return error.Corrupt;
                table[low] = .{ .value = @intCast(sub_start), .bits = @intCast(longest) };
            }
            var i = reversed >> root;
            while (i < sub_size) : (i += @as(usize, 1) << @intCast(length - root)) {
                table[sub_start + i] = .{ .value = symbol, .bits = @intCast(length - root) };
            }
            left[length] -= 1;
        }
        code <<= 1;
    }
    return size;
}

/// Decodes a complete stream held in memory. The caller owns the result.
pub fn decompressAlloc(gpa: Allocator, compressed: []const u8, options: Options) Error![]u8 {
    var input: Reader = .fixed(compressed);
    var decompress: Decompress = .init(&input, gpa, &.{}, options);
    defer decompress.deinit();
    return decompress.reader.allocRemaining(gpa, .unlimited) catch |err| switch (err) {
        error.OutOfMemory => |e| return e,
        error.ReadFailed => return decompress.err.?,
        error.StreamTooLong => unreachable, // no limit
    };
}

test {
    _ = tables;
    _ = @import("decompress_test.zig");
}
