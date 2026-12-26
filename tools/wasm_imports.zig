//! `zig build wasm-check` runs this on each .wasm it builds. A freestanding link
//! turns an unresolved `extern` symbol, a libc function among them, into an
//! import from the host, so a module that needs nothing has no import section.

const std = @import("std");

const wasm_bytes_max = 64 * 1024 * 1024;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) return error.InvalidArguments;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, args[1], arena, .limited(wasm_bytes_max));
    const count = try importCount(bytes);
    if (count == 0) return;
    std.debug.print("wasm-check: {s} imports {d} symbol(s) from its host\n", .{ args[1], count });
    std.process.exit(1);
}

fn importCount(bytes: []const u8) !u32 {
    var reader: std.Io.Reader = .fixed(bytes);
    if (!std.mem.eql(u8, try reader.take(8), "\x00asm\x01\x00\x00\x00")) return error.NotWasm;
    while (reader.seek < bytes.len) {
        const id = try reader.takeByte();
        const size = try reader.takeLeb128(u32);
        const section = try reader.take(size);
        if (id != 2) continue;
        var imports: std.Io.Reader = .fixed(section);
        return imports.takeLeb128(u32);
    }
    return 0;
}

test importCount {
    const header = "\x00asm\x01\x00\x00\x00";
    try std.testing.expectEqual(0, try importCount(header));
    // A type section, then an import section with two entries.
    try std.testing.expectEqual(2, try importCount(header ++ "\x01\x01\x00" ++ "\x02\x01\x02"));
    try std.testing.expectError(error.NotWasm, importCount("\x7fELF\x02\x01\x01\x00"));
}
