//! hpack: header compression for HTTP/2 (RFC 7541).
//!
//! `Decoder` and `Encoder` each own one dynamic table whose memory the caller
//! supplies, so a connection's compression state has a fixed size. Neither
//! allocates. The decoder treats every byte as hostile: it bounds each string,
//! the field count and the decoded list size, and any error except `Truncated`
//! is final because the peer's table can no longer be followed.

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
    /// The block ends inside a field. Nothing of that field was consumed, so
    /// the call can be repeated once more of the block has arrived.
    Truncated,
    InvalidHuffman,
    InvalidInteger,
    InvalidIndex,
    /// A table size update is above the limit, misplaced, or missing after the
    /// limit was lowered.
    InvalidTableSize,
    /// One field is larger than `field_bytes_max` or the scratch buffer.
    FieldTooLarge,
    /// The decoded list has more fields or octets than the options allow.
    HeaderListTooLarge,
    /// An earlier error left the table out of step with the peer.
    DecoderFailed,
};

pub const Decoder = struct {
    table: DynamicTable,
    options: Options,
    /// The largest capacity the peer may select: our acknowledged setting.
    capacity_limit: u32,
    /// The smallest limit since the last block, when the peer must announce a
    /// capacity no larger than it (RFC 7541 Section 4.2).
    update_required: ?u32 = null,
    at_block_start: bool = true,
    failed: bool = false,
    list_size: usize = 0,
    field_count: usize = 0,

    pub const Options = struct {
        /// Longest encoded name or value.
        field_bytes_max: usize = 16 * 1024,
        /// Largest decoded list, counting `Field.size` for each field. One
        /// encoded octet can name a table entry, so this bounds the expansion.
        list_size_max: usize = 64 * 1024,
        field_count_max: usize = 256,
    };

    /// The peer may use `default_table_capacity` until it acknowledges another
    /// limit, so the storage must hold at least that.
    pub fn init(storage: TableStorage, options: Options) Decoder {
        return .{
            .table = .init(storage, default_table_capacity),
            .options = options,
            .capacity_limit = default_table_capacity,
        };
    }

    /// Applies a new SETTINGS_HEADER_TABLE_SIZE, which the storage must hold.
    /// Call it between blocks, once the peer has acknowledged the setting.
    pub fn setCapacityLimit(decoder: *Decoder, limit: u32) void {
        assert(decoder.at_block_start);
        assert(limit <= decoder.table.capacityMax());
        decoder.capacity_limit = limit;
        if (limit < decoder.table.capacity) {
            decoder.table.setCapacity(limit);
            decoder.update_required = limit;
        }
    }

    /// Decodes the next field and advances `block` past it; returns null once
    /// the block is empty. The field's text is valid until the next call: it is
    /// in `block`, in `scratch` or in the dynamic table. `scratch` must hold a
    /// decoded name and value.
    pub fn next(decoder: *Decoder, block: *[]const u8, scratch: []u8) DecodeError!?Field {
        if (decoder.failed) return error.DecoderFailed;
        return decoder.nextChecked(block, scratch) catch |err| {
            if (err != error.Truncated) decoder.failed = true;
            return switch (err) {
                error.NoSpaceLeft, error.StringTooLong => error.FieldTooLarge,
                else => |other| other,
            };
        };
    }

    /// Ends the block. Fails if the peer still owes a table size update.
    pub fn finishBlock(decoder: *Decoder) DecodeError!void {
        if (decoder.failed) return error.DecoderFailed;
        if (decoder.update_required != null) {
            decoder.failed = true;
            return error.InvalidTableSize;
        }
        decoder.at_block_start = true;
        decoder.list_size = 0;
        decoder.field_count = 0;
    }

    const InnerError = DecodeError || prefix_coding.StringError || huffman.DecodeError;

    fn nextChecked(decoder: *Decoder, block: *[]const u8, scratch: []u8) InnerError!?Field {
        while (block.len > 0 and block.*[0] & 0xe0 == 0x20) {
            if (!decoder.at_block_start) return error.InvalidTableSize;
            const capacity = try prefix_coding.decodeInt(u32, 5, block.*);
            const limit = @min(decoder.capacity_limit, decoder.update_required orelse std.math.maxInt(u32));
            if (capacity.value > limit) return error.InvalidTableSize;
            decoder.table.setCapacity(capacity.value);
            decoder.update_required = null;
            block.* = block.*[capacity.len..];
        }
        if (block.len == 0) return null;
        if (decoder.update_required != null) return error.InvalidTableSize;

        const representation = try decoder.decodeField(block.*, scratch);
        const field = representation.field;
        decoder.field_count += 1;
        decoder.list_size += field.size();
        if (decoder.field_count > decoder.options.field_count_max or
            decoder.list_size > decoder.options.list_size_max) return error.HeaderListTooLarge;
        if (representation.insert) decoder.table.insert(field.name, field.value);
        block.* = block.*[representation.len..];
        decoder.at_block_start = false;
        return field;
    }

    const Representation = struct { field: Field, insert: bool, len: usize };

    fn decodeField(decoder: *Decoder, in: []const u8, scratch: []u8) InnerError!Representation {
        const first = in[0];
        if (first & 0x80 != 0) {
            const index = try prefix_coding.decodeInt(u32, 7, in);
            return .{ .field = try decoder.lookup(index.value), .insert = false, .len = index.len };
        }
        const insert = first & 0x40 != 0;
        const name_index = try prefix_coding.decodeInt(u32, if (insert) 6 else 4, in);
        var len = name_index.len;
        var free = scratch;
        const name = if (name_index.value != 0) name: {
            const name = (try decoder.lookup(name_index.value)).name;
            if (!insert or name_index.value <= static_table.len) break :name name;
            // Inserting may evict or move the entry that holds the name.
            if (name.len > free.len) return error.FieldTooLarge;
            const copy = free[0..name.len];
            @memcpy(copy, name);
            free = free[name.len..];
            break :name copy;
        } else name: {
            const literal = try prefix_coding.decodeString(7, in[len..], decoder.options.field_bytes_max);
            len += literal.len;
            const name = try literal.text(free);
            if (literal.is_huffman) free = free[name.len..];
            break :name name;
        };
        const literal = try prefix_coding.decodeString(7, in[len..], decoder.options.field_bytes_max);
        return .{
            .field = .{
                .name = name,
                .value = try literal.text(free),
                .never_index = first & 0xf0 == 0x10,
            },
            .insert = insert,
            .len = len + literal.len,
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
