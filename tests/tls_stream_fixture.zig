//! Linux test driver for two independent raw TLS listeners. Arguments are
//! POP and SMTP listen ports (both zero for direct binds), their upstream
//! ports, idle timeout and drain timeout in milliseconds. The parent owns
//! the other ends of the connections and controls transitions over pipes.
const std = @import("std");
const core_io = @import("core_io");
const stream = @import("ingress").tls_stream;

fn loopback(port: u16) core_io.Address {
    return .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
}

fn inherited(env: *const std.process.Environ.Map) !core_io.listen_fds.ActivationSet {
    return try core_io.listen_fds.parseEnvWithNames(
        std.os.linux.getpid(),
        env.get("LISTEN_PID"),
        env.get("LISTEN_FDS"),
        env.get("LISTEN_FDNAMES"),
    ) orelse error.MissingActivationSet;
}

fn command() !u8 {
    var byte: [1]u8 = undefined;
    if (try std.posix.read(std.posix.STDIN_FILENO, &byte) != 1) return error.SupervisorClosed;
    return byte[0];
}

fn reply(io: std.Io, comptime format: []const u8, args: anytype) !void {
    var buffer: [128]u8 = undefined;
    try std.Io.File.stdout().writeStreamingAll(io, try std.fmt.bufPrint(&buffer, format ++ "\n", args));
}

// Keep fixed-capacity connection state off the main thread's stack.
var server: stream.Server = .{};

fn serve(init: std.process.Init, config: stream.Config) !bool {
    const io = init.io;
    server.prepare(init.gpa, io, config) catch |err| switch (err) {
        error.ListenerMismatch => {
            try reply(io, "rejected {s}", .{@errorName(err)});
            return false;
        },
        else => return err,
    };
    defer server.deinit();
    const stamp = server.stamp();
    try reply(io, "prepared {d} {d}", .{ server.boundPort(0), server.boundPort(1) });

    // Drive the paused candidate too. The supervisor can exercise the
    // incumbent while this process has the same sockets open and polling.
    var input = [_]std.posix.pollfd{.{ .fd = std.posix.STDIN_FILENO, .events = std.posix.POLL.IN, .revents = 0 }};
    var draining = false;
    while (true) {
        if (try std.posix.poll(&input, 0) != 0) {
            switch (try command()) {
                'x' => {
                    var stale = stamp;
                    stale[0] ^= 1;
                    if (server.activate(stale)) {
                        return error.StaleStampAccepted;
                    } else |err| switch (err) {
                        error.StaleGeneration => try reply(io, "stale", .{}),
                        else => return err,
                    }
                },
                'a' => {
                    try server.activate(stamp);
                    try reply(io, "active", .{});
                },
                'd' => {
                    server.beginDrain();
                    draining = true;
                    try reply(io, "draining", .{});
                },
                else => return error.UnexpectedCommand,
            }
        }
        if (!try server.pump(10)) {
            if (!draining) return error.UnexpectedStop;
            return true;
        }
    }
}

pub fn main(init: std.process.Init) !void {
    var storage: [4096]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    var args = try init.minimal.args.iterateAllocator(fixed.allocator());
    _ = args.next();
    var ports: [4]u16 = undefined;
    for (&ports) |*port| port.* = try std.fmt.parseInt(u16, args.next() orelse return error.MissingPort, 10);
    if ((ports[0] == 0) != (ports[1] == 0) or ports[2] == 0 or ports[3] == 0) return error.InvalidPort;
    const idle = try std.fmt.parseInt(u32, args.next() orelse return error.MissingIdleTimeout, 10);
    const drain = try std.fmt.parseInt(u32, args.next() orelse return error.MissingDrainTimeout, 10);
    if (args.next() != null) return error.UnexpectedArgument;

    const cwd = std.Io.Dir.cwd();
    var certs: [2][16 * 1024]u8 = undefined;
    var keys: [2][8 * 1024]u8 = undefined;
    var listeners: [2]stream.Listener = undefined;
    inline for (.{ "pop", "smtp" }, 0..) |name, i| {
        const host = name ++ ".example.test";
        listeners[i] = .{
            .name = name,
            .bind = loopback(ports[i]),
            .upstream = loopback(ports[i + 2]),
            .host = host,
            .cert_pem = try cwd.readFile(init.io, host ++ "/fullchain.pem", &certs[i]),
            .key_pem = try cwd.readFile(init.io, host ++ "/privkey.pem", &keys[i]),
        };
    }
    // Leave the first listener's version floor at the public API default.
    listeners[1].tls_min_version = .tls1_2;
    if (!try serve(init, .{
        .listeners = &listeners,
        .inherited_fds = if (ports[0] != 0) try inherited(init.environ_map) else null,
        .idle_timeout_ms = idle,
        .drain_timeout_ms = drain,
    })) return;
    try reply(init.io, "stopped", .{});
    if (try command() != 'q') return error.UnexpectedCommand;
}
