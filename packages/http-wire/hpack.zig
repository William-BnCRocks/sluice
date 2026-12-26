//! hpack: header compression for HTTP/2 (RFC 7541).
//!
//! `Decoder` and `Encoder` each own one dynamic table whose memory the caller
//! supplies, so a connection's compression state has a fixed size. Neither
//! allocates. The decoder treats every byte as hostile. It takes a block in
//! pieces cut anywhere, keeps no encoded bytes, and follows the peer's table
//! through fields of any size, so a list that the caller finds too large costs
//! only that message. Any error is final, since the tables no longer agree.

const std = @import("std");
const huffman = @import("huffman.zig");
const prefix_coding = @import("prefix_coding.zig");
const assert = std.debug.assert;

/// SETTINGS_HEADER_TABLE_SIZE before any SETTINGS frame (RFC 9113 Section 6.5.2).
pub const default_table_capacity = 4096;
/// Bookkeeping octets that RFC 7541 Section 4.1 adds to every entry.
pub const entry_overhead = 32;

pub const Field = struct {
    name: []const u8,
    value: []const u8,
    /// Set when the field must not enter any compression table, here or at a
    /// later hop (RFC 7541 Section 7.1.3).
    never_index: bool = false,

    /// Size counted by table capacities and SETTINGS_MAX_HEADER_LIST_SIZE.
    pub fn size(field: Field) usize {
        return field.name.len + field.value.len + entry_overhead;
    }
};

pub const static_table = [_]Field{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-charset", .value = "" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "accept-ranges", .value = "" },
    .{ .name = "accept", .value = "" },
    .{ .name = "access-control-allow-origin", .value = "" },
    .{ .name = "age", .value = "" },
    .{ .name = "allow", .value = "" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "cache-control", .value = "" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-encoding", .value = "" },
    .{ .name = "content-language", .value = "" },
    .{ .name = "content-length", .value = "" },
    .{ .name = "content-location", .value = "" },
    .{ .name = "content-range", .value = "" },
    .{ .name = "content-type", .value = "" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "expect", .value = "" },
    .{ .name = "expires", .value = "" },
    .{ .name = "from", .value = "" },
    .{ .name = "host", .value = "" },
    .{ .name = "if-match", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "if-unmodified-since", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "max-forwards", .value = "" },
    .{ .name = "proxy-authenticate", .value = "" },
    .{ .name = "proxy-authorization", .value = "" },
    .{ .name = "range", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "refresh", .value = "" },
    .{ .name = "retry-after", .value = "" },
    .{ .name = "server", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = "strict-transport-security", .value = "" },
    .{ .name = "transfer-encoding", .value = "" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "vary", .value = "" },
    .{ .name = "via", .value = "" },
    .{ .name = "www-authenticate", .value = "" },
};

/// Entries with the same name are adjacent, so a name match also locates every
/// value the table has for it.
const static_names = blk: {
    @setEvalBranchQuota(20_000);
    var unique: [static_table.len]struct { []const u8, u8 } = undefined;
    var count: usize = 0;
    for (static_table, 0..) |field, index| {
        if (index > 0 and std.mem.eql(u8, static_table[index - 1].name, field.name)) continue;
        unique[count] = .{ field.name, index };
        count += 1;
    }
    break :blk std.StaticStringMap(u8).initComptime(unique[0..count].*);
};

/// Memory for one dynamic table.
pub const TableStorage = struct {
    text: []u8,
    entries: []TableEntry,

    /// Fixed storage for a table of at most `capacity_max` octets.
    pub fn Fixed(comptime capacity_max: u32) type {
        return struct {
            text: [textLen(capacity_max)]u8 = undefined,
            entries: [entryCount(capacity_max)]TableEntry = undefined,

            pub fn storage(fixed: *@This()) TableStorage {
                return .{ .text = &fixed.text, .entries = &fixed.entries };
            }
        };
    }

    /// Twice the capacity, so text moves at most once per capacity inserted.
    pub fn textLen(capacity_max: u32) usize {
        return @as(usize, capacity_max) * 2;
    }

    pub fn entryCount(capacity_max: u32) usize {
        return capacity_max / entry_overhead;
    }

    fn capacityMax(storage: TableStorage) u32 {
        const from_text: usize = storage.text.len / 2;
        const from_entries: usize = storage.entries.len * entry_overhead + (entry_overhead - 1);
        return @intCast(@min(from_text, from_entries, std.math.maxInt(u32)));
    }
};

pub const TableEntry = struct {
    offset: usize,
    name_len: u32,
    value_len: u32,
    name_hash: u32,

    fn size(entry: TableEntry) u32 {
        return entry.name_len + entry.value_len + entry_overhead;
    }
};

/// The dynamic table (RFC 7541 Section 2.3.2). Entry text is contiguous, and
/// `get` slices stay valid until the next `insert` or `setCapacity`.
pub const DynamicTable = struct {
    text: []u8,
    entries: []TableEntry,
    /// Position of the oldest entry in the ring.
    first: usize = 0,
    count: usize = 0,
    /// End of the newest entry's text.
    tail: usize = 0,
    /// Sum of entry sizes; never above `capacity`.
    size: u32 = 0,
    capacity: u32,

    pub fn init(storage: TableStorage, capacity: u32) DynamicTable {
        assert(capacity <= storage.capacityMax());
        return .{ .text = storage.text, .entries = storage.entries, .capacity = capacity };
    }

    fn capacityMax(table: *const DynamicTable) u32 {
        return (TableStorage{ .text = table.text, .entries = table.entries }).capacityMax();
    }

    /// Returns entry `index`, where 0 is the newest.
    pub fn get(table: *const DynamicTable, index: usize) ?Field {
        if (index >= table.count) return null;
        const entry = table.at(index);
        const text = table.text[entry.offset..][0 .. entry.name_len + entry.value_len];
        return .{ .name = text[0..entry.name_len], .value = text[entry.name_len..] };
    }

    fn at(table: *const DynamicTable, index: usize) *TableEntry {
        assert(index < table.count);
        return &table.entries[(table.first + table.count - 1 - index) % table.entries.len];
    }

    pub fn setCapacity(table: *DynamicTable, capacity: u32) void {
        assert(capacity <= table.capacityMax());
        table.capacity = capacity;
        table.evictTo(capacity);
    }

    fn evictTo(table: *DynamicTable, size_max: u32) void {
        while (table.size > size_max) {
            table.size -= table.at(table.count - 1).size();
            table.first = (table.first + 1) % table.entries.len;
            table.count -= 1;
        }
    }

    /// Adds a field, evicting old entries. A field larger than the table leaves
    /// it empty (RFC 7541 Section 4.4). The arguments must not alias the table.
    pub fn insert(table: *DynamicTable, name: []const u8, value: []const u8) void {
        const text_len = name.len + value.len;
        if (text_len + entry_overhead > table.capacity) return table.evictTo(0);
        const size: u32 = @intCast(text_len + entry_overhead);
        table.evictTo(table.capacity - size);
        if (table.text.len - table.tail < text_len) table.compact();

        const offset = table.tail;
        @memcpy(table.text[offset..][0..name.len], name);
        @memcpy(table.text[offset + name.len ..][0..value.len], value);
        table.tail += text_len;
        table.size += size;
        table.count += 1;
        table.at(0).* = .{
            .offset = offset,
            .name_len = @intCast(name.len),
            .value_len = @intCast(value.len),
            .name_hash = hashName(name),
        };
    }

    /// Moves the live text to the front. It is at most `capacity` octets, half
    /// of the text buffer, so an entry of any admissible size fits afterwards.
    fn compact(table: *DynamicTable) void {
        const start = if (table.count == 0) table.tail else table.at(table.count - 1).offset;
        std.mem.copyForwards(u8, table.text, table.text[start..table.tail]);
        for (0..table.count) |index| table.at(index).offset -= start;
        table.tail -= start;
    }

    const Match = struct { index: usize, has_value: bool };

    /// Finds the newest entry equal to the field, or else the newest with its name.
    fn find(table: *const DynamicTable, field: Field, name_only: bool) ?Match {
        const hash = hashName(field.name);
        var name_match: ?Match = null;
        for (0..table.count) |index| {
            if (table.at(index).name_hash != hash) continue;
            const entry = table.get(index).?;
            if (!std.mem.eql(u8, entry.name, field.name)) continue;
            if (name_only) return .{ .index = index, .has_value = false };
            if (std.mem.eql(u8, entry.value, field.value)) return .{ .index = index, .has_value = true };
            if (name_match == null) name_match = .{ .index = index, .has_value = false };
        }
        return name_match;
    }
};

fn hashName(name: []const u8) u32 {
    return @truncate(std.hash.Wyhash.hash(0, name));
}

pub const DecodeError = error{
    /// The block ends inside a field.
    Truncated,
    InvalidHuffman,
    InvalidInteger,
    InvalidIndex,
    /// A table size update is above the limit, misplaced, or missing after the
    /// limit was lowered.
    InvalidTableSize,
    /// An earlier error left the table out of step with the peer.
    DecoderFailed,
};

/// One decoded field. The text is valid until the next call to `next`.
pub const DecodedField = struct {
    field: Field,
    /// `Field.size` of the whole field. One encoded octet can name a table
    /// entry, so callers bound the list by the sum of this and by its count.
    size: usize,
    /// The scratch buffer was too short: `field` has only the part that fitted,
    /// the name first.
    truncated: bool,
};

pub const Decoder = struct {
    table: DynamicTable,
    /// The largest capacity the peer may select: our acknowledged setting.
    capacity_limit: u32,
    /// The smallest limit since the last block, when the peer must announce a
    /// capacity no larger than it (RFC 7541 Section 4.2).
    update_required: ?u32 = null,
    at_block_start: bool = true,
    failed: bool = false,

    // The field being decoded.
    step: Step = .start,
    integer: prefix_coding.IntDecoder(u32) = .{},
    insert: bool = false,
    never_index: bool = false,
    is_huffman: bool = false,
    /// Octets of the current string still to come.
    remaining: u32 = 0,
    text: huffman.Decoder = .{},
    /// Name from the static table; otherwise it is in the scratch buffer.
    static_name: ?[]const u8 = null,
    name_len: usize = 0,

    const Step = enum { start, indexed, size_update, name_index, name_len, name, value_len, value };

    /// The peer may use `default_table_capacity` until it acknowledges another
    /// limit, so the storage must hold at least that.
    pub fn init(storage: TableStorage) Decoder {
        return .{
            .table = .init(storage, default_table_capacity),
            .capacity_limit = default_table_capacity,
        };
    }

    /// Applies a new SETTINGS_HEADER_TABLE_SIZE, which the storage must hold.
    /// Call it between blocks, once the peer has acknowledged the setting.
    pub fn setCapacityLimit(decoder: *Decoder, limit: u32) void {
        assert(decoder.at_block_start and decoder.step == .start);
        assert(limit <= decoder.table.capacityMax());
        decoder.capacity_limit = limit;
        if (limit < decoder.table.capacity) {
            decoder.table.setCapacity(limit);
            decoder.update_required = limit;
        }
    }

    /// Decodes up to the next field and advances `block` past what it used.
    /// Returns null when the piece is used up, perhaps inside a field. `scratch`
    /// must be the same buffer until a field is returned, and must hold the text
    /// of any entry that fits the table.
    pub fn next(decoder: *Decoder, block: *[]const u8, scratch: []u8) DecodeError!?DecodedField {
        assert(scratch.len + entry_overhead >= decoder.table.capacity);
        if (decoder.failed) return error.DecoderFailed;
        return decoder.nextChecked(block, scratch) catch |err| {
            decoder.failed = true;
            return err;
        };
    }

    /// Ends the block. Fails if it ends inside a field, or if the peer still
    /// owes a table size update.
    pub fn finishBlock(decoder: *Decoder) DecodeError!void {
        if (decoder.failed) return error.DecoderFailed;
        errdefer decoder.failed = true;
        if (decoder.step != .start) return error.Truncated;
        if (decoder.update_required != null) return error.InvalidTableSize;
        decoder.at_block_start = true;
    }

    fn nextChecked(decoder: *Decoder, block: *[]const u8, scratch: []u8) DecodeError!?DecodedField {
        while (block.len > 0) {
            const first = block.*[0];
            switch (decoder.step) {
                .start => {
                    if (first & 0xe0 == 0x20) {
                        if (!decoder.at_block_start) return error.InvalidTableSize;
                        decoder.step = .size_update;
                        continue;
                    }
                    if (decoder.update_required != null) return error.InvalidTableSize;
                    decoder.at_block_start = false;
                    decoder.insert = first & 0xc0 == 0x40;
                    decoder.never_index = first & 0xf0 == 0x10;
                    decoder.step = if (first & 0x80 != 0) .indexed else .name_index;
                },
                .size_update => {
                    const capacity = try decoder.takeInt(5, block) orelse return null;
                    const limit = @min(decoder.capacity_limit, decoder.update_required orelse std.math.maxInt(u32));
                    if (capacity > limit) return error.InvalidTableSize;
                    decoder.table.setCapacity(capacity);
                    decoder.update_required = null;
                    decoder.step = .start;
                },
                .indexed => {
                    const field = try decoder.lookup(try decoder.takeInt(7, block) orelse return null);
                    decoder.step = .start;
                    return .{ .field = field, .size = field.size(), .truncated = false };
                },
                .name_index => {
                    const index = try decoder.takeInt(if (decoder.insert) 6 else 4, block) orelse return null;
                    decoder.static_name = null;
                    decoder.step = if (index == 0) .name_len else .value_len;
                    if (index == 0) continue;
                    const name = (try decoder.lookup(index)).name;
                    decoder.name_len = name.len;
                    // A table entry can be evicted or moved before the field is
                    // complete. It fits, since the scratch covers the table.
                    if (index <= static_table.len) decoder.static_name = name else @memcpy(scratch[0..name.len], name);
                },
                .name_len, .value_len => {
                    if (decoder.integer.shift == null) decoder.is_huffman = first & 0x80 != 0;
                    decoder.remaining = try decoder.takeInt(7, block) orelse return null;
                    decoder.text = .{};
                    decoder.step = if (decoder.step == .name_len) .name else .value;
                    // An empty string has no octets to wait for.
                    if (decoder.remaining == 0) if (try decoder.finishString(scratch)) |field| return field;
                },
                .name, .value => {
                    const out = scratch[@min(decoder.valueStart(), scratch.len)..];
                    const piece = block.*[0..@min(block.len, decoder.remaining)];
                    if (decoder.is_huffman) {
                        try decoder.text.feed(piece, out);
                    } else {
                        const fits = @min(piece.len, out.len -| decoder.text.len);
                        if (fits > 0) @memcpy(out[decoder.text.len..][0..fits], piece[0..fits]);
                        decoder.text.len += piece.len;
                    }
                    block.* = block.*[piece.len..];
                    decoder.remaining -= @intCast(piece.len);
                    if (decoder.remaining == 0) if (try decoder.finishString(scratch)) |field| return field;
                },
            }
        }
        return null;
    }

    /// Where the current string starts in the scratch buffer.
    fn valueStart(decoder: *const Decoder) usize {
        return if (decoder.step == .value and decoder.static_name == null) decoder.name_len else 0;
    }

    fn takeInt(decoder: *Decoder, prefix: u4, block: *[]const u8) DecodeError!?u32 {
        while (block.len > 0) {
            const octet = block.*[0];
            block.* = block.*[1..];
            const value = try decoder.integer.feed(prefix, octet) orelse continue;
            decoder.integer = .{};
            return value;
        }
        return null;
    }

    /// Ends the current string; after the value, the field is complete.
    fn finishString(decoder: *Decoder, scratch: []u8) DecodeError!?DecodedField {
        if (decoder.is_huffman) try decoder.text.finish();
        if (decoder.step == .name) {
            decoder.name_len = decoder.text.len;
            decoder.step = .value_len;
            return null;
        }
        const start = @min(decoder.valueStart(), scratch.len);
        const value_len = decoder.text.len;
        const value = scratch[start..][0..@min(value_len, scratch.len - start)];
        const name = decoder.static_name orelse scratch[0..start];
        decoder.step = .start;
        const truncated = name.len < decoder.name_len or value.len < value_len;
        if (decoder.insert) {
            // A truncated field is larger than the table, so it only empties it.
            if (truncated) decoder.table.evictTo(0) else decoder.table.insert(name, value);
        }
        return .{
            .field = .{ .name = name, .value = value, .never_index = decoder.never_index },
            .size = decoder.name_len + value_len + entry_overhead,
            .truncated = truncated,
        };
    }

    fn lookup(decoder: *const Decoder, index: u32) error{InvalidIndex}!Field {
        if (index == 0) return error.InvalidIndex;
        if (index <= static_table.len) return static_table[index - 1];
        return decoder.table.get(index - static_table.len - 1) orelse error.InvalidIndex;
    }
};

pub const Encoder = struct {
    table: DynamicTable,
    /// Our own ceiling, whatever the peer allows.
    capacity_max: u32,
    /// The smallest capacity since the last block, when an update is owed.
    update_owed: ?u32 = null,

    /// Both sides start from `default_table_capacity`, so a smaller table has
    /// to be announced in the first block. The storage must hold `capacity_max`.
    pub fn init(storage: TableStorage, capacity_max: u32) Encoder {
        assert(capacity_max <= storage.capacityMax());
        const capacity = @min(capacity_max, default_table_capacity);
        return .{
            .table = .init(storage, capacity),
            .capacity_max = capacity_max,
            .update_owed = if (capacity < default_table_capacity) capacity else null,
        };
    }

    /// Applies the peer's SETTINGS_HEADER_TABLE_SIZE. The next block announces
    /// the change, and the lowest value in between if there were several.
    pub fn setPeerLimit(encoder: *Encoder, limit: u32) void {
        const capacity = @min(limit, encoder.capacity_max);
        if (capacity == encoder.table.capacity and encoder.update_owed == null) return;
        encoder.table.setCapacity(capacity);
        encoder.update_owed = @min(capacity, encoder.update_owed orelse capacity);
    }

    /// Largest output of `beginBlock`.
    pub const block_prefix_max = 2 * prefix_coding.intLenMax(u32);

    /// Writes the table size updates that a block must start with.
    pub fn beginBlock(encoder: *Encoder, out: []u8) error{NoSpaceLeft}!usize {
        const lowest = encoder.update_owed orelse return 0;
        if (out.len < block_prefix_max) return error.NoSpaceLeft;
        encoder.update_owed = null;
        const capacity = encoder.table.capacity;
        var len: usize = 0;
        if (lowest < capacity) len = prefix_coding.encodeInt(u32, 5, 0x20, lowest, out);
        return len + prefix_coding.encodeInt(u32, 5, 0x20, capacity, out[len..]);
    }

    /// Largest output of `encodeField` for this field.
    pub fn encodedLenMax(field: Field) usize {
        return prefix_coding.intLenMax(u32) + prefix_coding.stringLenMax(field.name.len) +
            prefix_coding.stringLenMax(field.value.len);
    }

    /// Writes one field, whose name must already be lowercase. Needs room for
    /// `encodedLenMax(field)`; without it nothing changes.
    pub fn encodeField(encoder: *Encoder, field: Field, out: []u8) error{NoSpaceLeft}!usize {
        assert(encoder.update_owed == null);
        if (out.len < encodedLenMax(field)) return error.NoSpaceLeft;
        const indexing = chooseIndexing(field, encoder.table.capacity);
        const match = encoder.find(field, indexing == .never);
        if (match) |found| if (found.has_value) {
            return prefix_coding.encodeInt(u32, 7, 0x80, @intCast(found.index), out);
        };

        const name_index: u32 = if (match) |found| @intCast(found.index) else 0;
        var len = switch (indexing) {
            .insert => prefix_coding.encodeInt(u32, 6, 0x40, name_index, out),
            .without => prefix_coding.encodeInt(u32, 4, 0x00, name_index, out),
            .never => prefix_coding.encodeInt(u32, 4, 0x10, name_index, out),
        };
        if (match == null) len += prefix_coding.encodeString(7, 0, field.name, out[len..]);
        len += prefix_coding.encodeString(7, 0, field.value, out[len..]);
        if (indexing == .insert) encoder.table.insert(field.name, field.value);
        return len;
    }

    /// Looks through both tables; indices are those of RFC 7541 Section 2.3.3.
    fn find(encoder: *const Encoder, field: Field, name_only: bool) ?DynamicTable.Match {
        const static_name: ?usize = if (static_names.get(field.name)) |index| index else null;
        if (static_name) |first| {
            if (name_only) return .{ .index = first + 1, .has_value = false };
            for (static_table[first..], first + 1..) |entry, index| {
                if (!std.mem.eql(u8, entry.name, field.name)) break;
                if (std.mem.eql(u8, entry.value, field.value)) return .{ .index = index, .has_value = true };
            }
        }
        const dynamic = encoder.table.find(field, name_only);
        if (static_name) |first| if (dynamic == null or !dynamic.?.has_value) {
            return .{ .index = first + 1, .has_value = false };
        };
        const found = dynamic orelse return null;
        return .{ .index = found.index + static_table.len + 1, .has_value = found.has_value };
    }
};

pub const Indexing = enum { insert, without, never };

/// Credentials and short cookies are never indexed, since table hits would let
/// an attacker who controls other fields test guesses against them. Values that
/// rarely repeat, or would flush most of the table, are sent without indexing.
pub fn chooseIndexing(field: Field, capacity: u32) Indexing {
    if (field.never_index) return .never;
    const Rule = enum { secret, secret_if_short, unlikely_to_repeat };
    const rules = std.StaticStringMap(Rule).initComptime(.{
        .{ "authorization", .secret },
        .{ "proxy-authorization", .secret },
        .{ "cookie", .secret_if_short },
        .{ ":path", .unlikely_to_repeat },
        .{ "age", .unlikely_to_repeat },
        .{ "content-length", .unlikely_to_repeat },
        .{ "etag", .unlikely_to_repeat },
        .{ "if-modified-since", .unlikely_to_repeat },
        .{ "if-none-match", .unlikely_to_repeat },
        .{ "location", .unlikely_to_repeat },
        .{ "set-cookie", .unlikely_to_repeat },
    });
    if (rules.get(field.name)) |rule| switch (rule) {
        .secret => return .never,
        .secret_if_short => if (field.value.len < short_cookie_bytes) return .never,
        .unlikely_to_repeat => return .without,
    };
    return if (field.size() > capacity / 4 * 3) .without else .insert;
}

const short_cookie_bytes = 20;

test {
    _ = @import("hpack_test.zig");
}
