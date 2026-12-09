//! sluice-static: Zero-C-dependency static HTTP/1.1 dev server CLI.
//!
//! Usage:
//!   sluice-static [--host 127.0.0.1] [--port 8080] [--root DIR]... [--max-requests N]

const std = @import("std");
const http_server = @import("http_server");
const dev = http_server.static_dev_server;

pub const CliConfig = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 8080,
    roots: [dev.roots_max][]const u8 = undefined,
    root_count: usize = 0,
    index_file: []const u8 = "index.html",
    max_requests: u32 = 0,
    show_help: bool = false,

    pub fn rootSlice(self: *const CliConfig) []const []const u8 {
        if (self.root_count == 0) return &.{"."};
        return self.roots[0..self.root_count];
    }
};

pub const ParseError = error{
    MissingFlagValue,
    InvalidPort,
    InvalidMaxRequests,
    TooManyRoots,
    EmptyRoot,
    EmptyHost,
    EmptyIndexFile,
    UnknownArgument,
};

pub fn parseArgs(argv: []const []const u8) ParseError!CliConfig {
    var cfg = CliConfig{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            cfg.show_help = true;
        } else if (std.mem.eql(u8, arg, "--host")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            if (argv[i].len == 0) return error.EmptyHost;
            cfg.host = argv[i];
        } else if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.port = std.fmt.parseInt(u16, argv[i], 10) catch return error.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--root")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            if (argv[i].len == 0) return error.EmptyRoot;
            if (cfg.root_count >= dev.roots_max) return error.TooManyRoots;
            cfg.roots[cfg.root_count] = argv[i];
            cfg.root_count += 1;
        } else if (std.mem.eql(u8, arg, "--index")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            if (argv[i].len == 0) return error.EmptyIndexFile;
            cfg.index_file = argv[i];
        } else if (std.mem.eql(u8, arg, "--max-requests")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.max_requests = std.fmt.parseInt(u32, argv[i], 10) catch return error.InvalidMaxRequests;
        } else {
            return error.UnknownArgument;
        }
    }
    return cfg;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var args_it = try init.minimal.args.iterateAllocator(init.gpa);
    defer args_it.deinit();
    _ = args_it.next();

    var argv_buf: [64][]const u8 = undefined;
    var argc: usize = 0;
    while (args_it.next()) |arg| {
        if (argc >= argv_buf.len) return error.TooManyArguments;
        argv_buf[argc] = arg;
        argc += 1;
    }

    const cli = try parseArgs(argv_buf[0..argc]);
    if (cli.show_help) {
        std.debug.print(
            "usage: sluice-static [--host 127.0.0.1] [--port 8080] [--root DIR]... [--index index.html] [--max-requests N]\n",
            .{},
        );
        return;
    }

    const srv_cfg: dev.Config = .{
        .host = cli.host,
        .port = cli.port,
        .roots = cli.rootSlice(),
        .index_file = cli.index_file,
        .max_requests = cli.max_requests,
    };
    var listener = try dev.bindListener(io, srv_cfg);
    defer listener.close(io);

    const bound_port = listener.bound_addr.port;
    const is_ipv6_literal = std.mem.indexOfScalar(u8, cli.host, ':') != null;
    if (is_ipv6_literal) {
        std.debug.print("sluice-static listening on http://[{s}]:{d}/\n", .{ cli.host, bound_port });
    } else {
        std.debug.print("sluice-static listening on http://{s}:{d}/\n", .{ cli.host, bound_port });
    }
    try dev.runListener(io, &listener, srv_cfg);
}

test "sluice-static parseArgs supports ordered --root flags, --port, and rejects bad values" {
    const parsed = try parseArgs(&.{ "--host", "127.0.0.1", "--port", "8088", "--root", "hosts/web", "--root", "zig-out/web", "--max-requests", "4" });
    try std.testing.expectEqualStrings("127.0.0.1", parsed.host);
    try std.testing.expectEqual(@as(u16, 8088), parsed.port);
    try std.testing.expectEqual(@as(usize, 2), parsed.root_count);
    try std.testing.expectEqualStrings("hosts/web", parsed.rootSlice()[0]);
    try std.testing.expectEqualStrings("zig-out/web", parsed.rootSlice()[1]);
    try std.testing.expectEqual(@as(u32, 4), parsed.max_requests);

    const def = try parseArgs(&.{});
    try std.testing.expectEqual(@as(u16, 8080), def.port);
    try std.testing.expectEqualStrings(".", def.rootSlice()[0]);

    try std.testing.expectError(error.InvalidPort, parseArgs(&.{ "--port", "not-a-port" }));
    try std.testing.expectError(error.MissingFlagValue, parseArgs(&.{"--root"}));
    try std.testing.expectError(error.UnknownArgument, parseArgs(&.{"--unknown"}));
}
