//! Root of `zig build wasm-check`: compiles one socket-free module (`subject`)
//! for wasm32-freestanding, without libc or C.
//!
//! Zig analyzes lazily, so importing a module proves nothing. `surface` takes
//! the address of every non-generic function reachable from the module's public
//! declarations, which forces each body through semantic analysis and code
//! generation. A generic function has no address, so `exercise` calls the ones
//! that matter with runtime arguments. A module listed in build.zig is covered
//! by `surface` alone; give it an `exercise` branch when it has generics.

const std = @import("std");
const builtin = @import("builtin");
const subject = @import("subject");
const subject_name = @import("wasm_check_options").name;

comptime {
    std.debug.assert(builtin.target.cpu.arch.isWasm());
    std.debug.assert(builtin.target.os.tag == .freestanding);
    std.debug.assert(!builtin.link_libc);
}

const Walk = struct {
    functions: []const *const anyopaque = &.{},
    seen: []const type = &.{},

    fn visit(walk: *Walk, comptime T: type) void {
        for (walk.seen) |seen| if (seen == T) return;
        walk.seen = walk.seen ++ .{T};
        for (std.meta.declarations(T)) |name| {
            const Decl = @TypeOf(@field(T, name));
            if (Decl == type) {
                const Child = @field(T, name);
                switch (@typeInfo(Child)) {
                    .@"struct", .@"union", .@"enum", .@"opaque" => walk.visit(Child),
                    else => {},
                }
            } else switch (@typeInfo(Decl)) {
                .@"fn" => |info| if (!info.is_generic and info.return_type != type) {
                    walk.functions = walk.functions ++ .{@as(*const anyopaque, @ptrCast(&@field(T, name)))};
                },
                else => {},
            }
        }
    }
};

const surface = surface: {
    @setEvalBranchQuota(1_000_000);
    var walk: Walk = .{};
    walk.visit(subject);
    const functions = walk.functions;
    break :surface functions[0..functions.len].*;
};

comptime {
    if (surface.len == 0) @compileError(subject_name ++ " has no public function to check");
}

export fn wasm_check_surface(index: usize) usize {
    return if (index < surface.len) @intFromPtr(surface[index]) else surface.len;
}

/// Calls the module's key entry points on bytes the compiler cannot see.
export fn wasm_check_exercise(input_ptr: [*]u8, input_len: usize) usize {
    const input = input_ptr[0..input_len];
    var out: [512]u8 = undefined;
    var total: usize = 0;
    if (comptime std.mem.eql(u8, subject_name, "http_framing")) {
        if (subject.parseHttp1Head(input)) |request| total +%= request.path.len else |_| {}
        if (subject.parseHttp1HeadWithLimits(input, 1024, 8)) |request| total +%= request.header_count else |_| {}
        if (subject.parseHttp1ResponseHead(input)) |response| total +%= response.status else |_| {}
        if (subject.encodeHttp1RequestHead(.{ .host = input, .path = input }, input_len, &out)) |head| total +%= head.len else |_| {}
        var chunked: subject.ChunkedDecoder = .{};
        if (chunked.feed(input, &out)) |fed| total +%= fed.consumed else |_| {}
        var sse: subject.SseDecoder(256) = .{};
        var cursor: usize = 0;
        if (sse.nextEvent(input, &cursor)) |_| total +%= cursor else |_| {}
        if (subject.multipart.Iterator.init(input, input)) |iterator| {
            var parts = iterator;
            if (parts.next()) |_| total +%= 1 else |_| {}
        } else |_| {}
    } else if (comptime std.mem.eql(u8, subject_name, "realtime")) {
        if (subject.parseFrameHeader(input, true)) |frame| total +%= frame.header_len else |_| {}
        if (subject.encodeServerFrame(.binary, true, input, &out)) |frame| total +%= frame.len else |_| {}
        if (subject.encodeClientFrame(.text, true, input, .{ 1, 2, 3, 4 }, &out)) |frame| total +%= frame.len else |_| {}
        var accept: [28]u8 = undefined;
        subject.computeAcceptKey(input, &accept);
        total +%= accept[0];
    }
    return total;
}
