//! Runs the tests selected by `-Dtest-filter` and fails when a filter selects none.
//!
//! The compiler's own test filter drops tests in files that are analyzed only
//! because some other, filtered-out test uses them. The test binaries here are
//! complete, and this tool asks their standard runner for just the selected tests.

const std = @import("std");
const Message = std.zig.Server.Message;

const usage = "usage: test-filter --filter TEXT [--filter TEXT]... STEP TEST_BINARY [STEP TEST_BINARY]...\n";

/// Unnamed blocks are called `<module path>.test_N`; named ones contain `.test.` or `.decltest.`.
fn isNamed(name: []const u8) bool {
    return std.mem.find(u8, name, ".test.") != null or std.mem.find(u8, name, ".decltest.") != null;
}

/// Counts the test for every filter that selects it, so each filter must match on its own.
fn select(name: []const u8, filters: []const []const u8, matches: []usize) bool {
    if (!isNamed(name)) return false;
    var selected = false;
    for (filters, matches) |filter, *count| {
        if (std.mem.find(u8, name, filter) == null) continue;
        count.* += 1;
        selected = true;
    }
    return selected;
}

fn parseNames(arena: std.mem.Allocator, body: []const u8) ![]const []const u8 {
    var reader: std.Io.Reader = .fixed(body);
    const header = try reader.takeStruct(Message.TestMetadata, .little);
    const offsets = try arena.alloc(u32, header.tests_len);
    for (offsets) |*offset| offset.* = try reader.takeInt(u32, .little);
    for (offsets) |_| _ = try reader.takeInt(u32, .little); // Expected panic messages.
    const strings = try reader.take(header.string_bytes_len);
    const names = try arena.alloc([]const u8, offsets.len);
    for (offsets, names) |offset, *name| {
        if (offset >= strings.len) return error.InvalidTestMetadata;
        name.* = std.mem.sliceTo(strings[offset..], 0);
    }
    return names;
}

/// Skips progress messages and returns the body of the next `tag` message.
fn receive(arena: std.mem.Allocator, client: *const std.zig.Client, tag: Message.Tag) ![]const u8 {
    while (true) {
        const header = try client.receiveMessage();
        const body = try client.in.readAlloc(arena, header.bytes_len);
        if (header.tag == tag) return body;
    }
}

/// Returns whether every selected test passed or was skipped.
fn runBinary(
    arena: std.mem.Allocator,
    io: std.Io,
    step: []const u8,
    binary: []const u8,
    filters: []const []const u8,
    matches: []usize,
) !bool {
    var child = try std.process.spawn(io, .{ .argv = &.{ binary, "--listen=-" }, .stdin = .pipe, .stdout = .pipe });
    defer child.kill(io);
    var in_buffer: [4096]u8 = undefined;
    var out_buffer: [256]u8 = undefined;
    var in = child.stdout.?.readerStreaming(io, &in_buffer);
    var out = child.stdin.?.writerStreaming(io, &out_buffer);
    const client: std.zig.Client = .{ .in = &in.interface, .out = &out.interface };

    try client.serveBodylessMessage(.query_test_metadata);
    const names = try parseNames(arena, try receive(arena, &client, .test_metadata));
    var passed = true;
    for (names, 0..) |name, index| {
        if (!select(name, filters, matches)) continue;
        std.debug.print("{s}: {s}\n", .{ step, name });
        const body = result: {
            client.serveRunTest(@intCast(index)) catch |err| break :result err;
            break :result receive(arena, &client, .test_results);
        } catch |err| {
            std.debug.print("error: {s} stopped in this test ({t}); later matches in it did not run\n", .{ step, err });
            return false;
        };
        var reader: std.Io.Reader = .fixed(body);
        const flags = (try reader.takeStruct(Message.TestResults, .little)).flags;
        const ok = flags.status != .fail and flags.log_err_count == 0 and flags.leak_count == 0;
        std.debug.print("  {t}, {d} errors logged, {d} leaks\n", .{ flags.status, flags.log_err_count, flags.leak_count });
        if (!ok) passed = false;
    }
    try client.serveBodylessMessage(.exit);
    const term = try child.wait(io);
    if (term == .exited and term.exited == 0) return passed;
    std.debug.print("error: {s} ended with {any}\n", .{ step, term });
    return false;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var filters: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i + 1 < args.len and std.mem.eql(u8, args[i], "--filter")) : (i += 2) try filters.append(arena, args[i + 1]);
    const binaries = args[i..];
    if (filters.items.len == 0 or binaries.len == 0 or binaries.len % 2 != 0) {
        std.debug.print(usage, .{});
        std.process.exit(2);
    }

    const matches = try arena.alloc(usize, filters.items.len);
    @memset(matches, 0);
    var failed = false;
    var pair: usize = 0;
    while (pair < binaries.len) : (pair += 2) {
        if (!try runBinary(arena, init.io, binaries[pair], binaries[pair + 1], filters.items, matches)) failed = true;
    }
    for (filters.items, matches) |filter, count| {
        if (count != 0) continue;
        std.debug.print("error: -Dtest-filter={s} matched no tests in", .{filter});
        pair = 0;
        while (pair < binaries.len) : (pair += 2) std.debug.print(" {s}", .{binaries[pair]});
        std.debug.print("\n", .{});
        failed = true;
    }
    if (failed) std.process.exit(1);
}

test "only named tests count as filter matches" {
    const filters = [_][]const u8{ "order", "a / b... in", "test_1", "absent" };
    var matches: [filters.len]usize = @splat(0);
    try std.testing.expect(!select("root.test_0", &filters, &matches));
    try std.testing.expect(!select("pool.In.test_1", &filters, &matches));
    try std.testing.expect(select("dispatch.test.keeps a / b... in order", &filters, &matches));
    try std.testing.expect(select("pool.decltest.order", &filters, &matches));
    try std.testing.expect(select("pool.test.test_1", &filters, &matches));
    try std.testing.expect(!select("pool.test.other", &filters, &matches));
    try std.testing.expectEqualSlices(usize, &.{ 2, 1, 1, 0 }, &matches);
}
