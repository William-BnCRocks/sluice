//! Runs the tests selected by `-Dtest-filter` and fails when a filter selects none.
//!
//! The compiler's own test filter drops tests in files that are analyzed only
//! because some other, filtered-out test uses them. The test binaries here are
//! complete, and this tool asks their standard runner for just the selected tests.

const std = @import("std");
const Message = std.zig.Server.Message;

const usage = "usage: test-filter --filter TEXT [--filter TEXT]... BINARY [BINARY]...\n" ++
    "BINARY is [--emulator=PROGRAM] [--libc-runtimes=DIR] STEP TEST_BINARY\n";

const Binary = struct {
    step: []const u8,
    path: []const u8,
    /// Runs a binary built for another target.
    emulator: ?[]const u8 = null,
    /// QEMU's prefix for the target's dynamic linker and libc.
    libc_runtimes: ?[]const u8 = null,

    fn argv(self: Binary, buffer: *[5][]const u8) []const []const u8 {
        var list: std.ArrayList([]const u8) = .initBuffer(buffer);
        if (self.emulator) |program| {
            list.appendAssumeCapacity(program);
            if (self.libc_runtimes) |dir| list.appendSliceAssumeCapacity(&.{ "-L", dir });
        }
        list.appendSliceAssumeCapacity(&.{ self.path, "--listen=-" });
        return list.items;
    }
};

fn parseBinaries(arena: std.mem.Allocator, args: []const []const u8) ![]const Binary {
    var binaries: std.ArrayList(Binary) = .empty;
    var rest = args;
    while (rest.len != 0) {
        var binary: Binary = .{ .step = undefined, .path = undefined };
        if (std.mem.cutPrefix(u8, rest[0], "--emulator=")) |program| {
            binary.emulator = program;
            rest = rest[1..];
        }
        // The build passes this whenever it is configured, emulator or not.
        if (rest.len != 0) if (std.mem.cutPrefix(u8, rest[0], "--libc-runtimes=")) |dir| {
            binary.libc_runtimes = dir;
            rest = rest[1..];
        };
        if (rest.len < 2) return error.InvalidArguments;
        binary.step = rest[0];
        binary.path = rest[1];
        rest = rest[2..];
        try binaries.append(arena, binary);
    }
    if (binaries.items.len == 0) return error.InvalidArguments;
    return binaries.items;
}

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

/// Returns the indexes of all selected tests. Selection finishes before any test
/// runs, so a test that stops the binary cannot hide a later match.
fn selectAll(arena: std.mem.Allocator, names: []const []const u8, filters: []const []const u8, matches: []usize) ![]const u32 {
    var selected: std.ArrayList(u32) = .empty;
    for (names, 0..) |name, index| {
        if (select(name, filters, matches)) try selected.append(arena, @intCast(index));
    }
    return selected.items;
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
    binary: Binary,
    filters: []const []const u8,
    matches: []usize,
) !bool {
    const step = binary.step;
    var argv_buffer: [5][]const u8 = undefined;
    var child = try std.process.spawn(io, .{ .argv = binary.argv(&argv_buffer), .stdin = .pipe, .stdout = .pipe });
    defer child.kill(io);
    var in_buffer: [4096]u8 = undefined;
    var out_buffer: [256]u8 = undefined;
    var in = child.stdout.?.readerStreaming(io, &in_buffer);
    var out = child.stdin.?.writerStreaming(io, &out_buffer);
    const client: std.zig.Client = .{ .in = &in.interface, .out = &out.interface };

    try client.serveBodylessMessage(.query_test_metadata);
    const names = try parseNames(arena, try receive(arena, &client, .test_metadata));
    var passed = true;
    for (try selectAll(arena, names, filters, matches)) |index| {
        std.debug.print("{s}: {s}\n", .{ step, names[index] });
        const body = result: {
            client.serveRunTest(index) catch |err| break :result err;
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

fn usageExit() noreturn {
    std.debug.print(usage, .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var filters: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i + 1 < args.len and std.mem.eql(u8, args[i], "--filter")) : (i += 2) try filters.append(arena, args[i + 1]);
    if (filters.items.len == 0) usageExit();
    const binaries = parseBinaries(arena, args[i..]) catch |err| switch (err) {
        error.InvalidArguments => usageExit(),
        error.OutOfMemory => return err,
    };

    const matches = try arena.alloc(usize, filters.items.len);
    @memset(matches, 0);
    var failed = false;
    for (binaries) |binary| {
        if (!try runBinary(arena, init.io, binary, filters.items, matches)) failed = true;
    }
    for (filters.items, matches) |filter, count| {
        if (count != 0) continue;
        std.debug.print("error: -Dtest-filter={s} matched no tests in", .{filter});
        for (binaries) |binary| std.debug.print(" {s}", .{binary.step});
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

test "a configured emulator prefixes only its own binary" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const binaries = try parseBinaries(arena, &.{
        "--emulator=qemu-aarch64", "--libc-runtimes=/libc", "one",  "/one",
        "--emulator=wine",         "two",                   "/two", "--libc-runtimes=/libc",
        "three",                   "/three",
    });
    const expected = [_][]const []const u8{
        &.{ "qemu-aarch64", "-L", "/libc", "/one", "--listen=-" },
        &.{ "wine", "/two", "--listen=-" },
        &.{ "/three", "--listen=-" },
    };
    try std.testing.expectEqual(expected.len, binaries.len);
    var buffer: [5][]const u8 = undefined;
    for (expected, binaries) |want, binary| try std.testing.expectEqualDeep(want, binary.argv(&buffer));
    try std.testing.expectEqualStrings("two", binaries[1].step);
    for ([_][]const []const u8{ &.{}, &.{"one"}, &.{ "--emulator=wine", "one" }, &.{"--libc-runtimes=/libc"} }) |bad| {
        try std.testing.expectError(error.InvalidArguments, parseBinaries(arena, bad));
    }
}
