//! Test-only resolver helper for the OTLP exporter tests, built by `zig build test`.
//!
//! `otlp-resolve-fixture MODE [FILE] HOST LIFETIME_MS`, where MODE is:
//! * `system`: the real helper, resolving HOST with the system lookup.
//! * `file`: writes FILE verbatim to stdout and exits.
//! * `linger`: writes FILE, closes stdout and stays alive for 20 s.
//! * `stall`: writes nothing and stays alive for 20 s.
//! * `expire`: the real helper with a lookup that never returns, so only its
//!   lifetime ends it.

const std = @import("std");
const telemetry = @import("telemetry");
const otlp_resolve = telemetry.otlp_resolve;

fn lookupForever(io: std.Io, host: std.Io.net.HostName) anyerror!otlp_resolve.Addresses {
    _ = host;
    try io.sleep(.fromSeconds(600), .awake);
    return error.UnknownHostName;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var arg_buf: [4096]u8 = undefined;
    var arg_fba = std.heap.FixedBufferAllocator.init(&arg_buf);
    var it = try init.minimal.args.iterateAllocator(arg_fba.allocator());
    var args: [5][]const u8 = undefined;
    var n: usize = 0;
    while (it.next()) |arg| : (n += 1) {
        if (n == args.len) return error.UnexpectedArgument;
        args[n] = arg;
    }
    if (n < 4) return error.MissingArgument;
    const mode = args[1];
    if (std.mem.eql(u8, mode, "system")) return otlp_resolve.helperMain(io, args[2], args[3]);
    if (std.mem.eql(u8, mode, "expire")) return otlp_resolve.serveHelper(io, args[2], args[3], lookupForever);
    if (std.mem.eql(u8, mode, "stall")) return io.sleep(.fromSeconds(20), .awake);

    if (@import("builtin").os.tag == .linux and std.mem.eql(u8, mode, "closed-fd")) {
        const linux = std.os.linux;
        const fd = try std.fmt.parseInt(linux.fd_t, args[2], 10);
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) != .BADF) return error.InheritedDescriptor;
        try std.Io.File.stdout().writeStreamingAll(io, "127.0.0.1\nend\n");
        return;
    }

    var content: [1024]u8 = undefined;
    const text = try std.Io.Dir.cwd().readFile(io, args[2], &content);
    const stdout = std.Io.File.stdout();
    var w = stdout.writerStreaming(io, &.{});
    try w.interface.writeAll(text);
    if (std.mem.eql(u8, mode, "linger")) {
        stdout.close(io);
        try io.sleep(.fromSeconds(20), .awake);
    }
}
