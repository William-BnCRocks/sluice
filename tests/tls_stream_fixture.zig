//! Linux test driver for two independent raw TLS listeners. Arguments are
//! POP and SMTP listen ports (both zero for direct binds), their upstream
//! ports, idle timeout and drain timeout in milliseconds. The parent owns
//! the other ends of the connections and controls transitions over pipes.
const std = @import("std");
const core_io = @import("core_io");
const stream = @import("ingress").tls_stream;

const Listener = stream.Listener(8);

fn loopback(port: u16, ipv6: bool) std.Io.net.IpAddress {
    if (ipv6) return .{ .ip6 = .loopback(port) };
    return .{ .ip4 = .loopback(port) };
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

fn report(io: std.Io, listener: *const Listener) !void {
    const s = listener.stats();
    const failures = s.tls_failures + s.client_errors + s.origin_errors + s.connect_failures;
    const expired = s.handshake_timeouts + s.connect_timeouts + s.idle_timeouts + s.shutdown_timeouts;
    if (s.accepted != s.completed + failures + expired + s.forced_drain) return error.UnaccountedSession;
    try reply(io, "counts {d} {d} {d} {d} {d} {d} {d} {d} {d} {d} {d}", .{
        s.accepted,           s.completed,        s.tls_failures,  s.client_errors,     s.origin_errors, s.connect_failures,
        s.handshake_timeouts, s.connect_timeouts, s.idle_timeouts, s.shutdown_timeouts, s.forced_drain,
    });
}

fn serve(init: std.process.Init, ports: [4]u16, idle: u32, drain: u32, ipv6: bool) !bool {
    const io = init.io;
    var descriptors = if (ports[0] != 0) try inherited(init.environ_map) else null;
    const activation = if (descriptors) |*set| set else null;
    defer if (activation) |set| {
        _ = set.closeUnusedPosix();
    };
    const listeners = try init.gpa.create([2]Listener);
    defer init.gpa.destroy(listeners);
    var initialized: usize = 0;
    defer for (listeners[0..initialized]) |*listener| listener.deinit(io);
    var stamps: [2]stream.Stamp = undefined;
    inline for (.{ "pop", "smtp" }, 0..) |name, i| {
        const host = name ++ ".example.test";
        var config = stream.Config{
            .name = name,
            .listen = loopback(ports[i], ipv6),
            .upstream = loopback(ports[i + 2], ipv6),
            .sni_host = host,
            .timeouts = .{ .idle_ms = idle },
            .drain_timeout_ms = drain,
        };
        if (i == 1) config.tls_min_version = .tls1_2;
        var cert: [16 * 1024]u8 = undefined;
        var key: [8 * 1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        const chain = try std.Io.Dir.cwd().readFile(io, host ++ "/fullchain.pem", &cert);
        const private = try std.Io.Dir.cwd().readFile(io, host ++ "/privkey.pem", &key);
        listeners[i].initInPlace(io, config, activation, chain, private) catch |err| switch (err) {
            error.InheritedAddressMismatch => {
                try reply(io, "rejected {s}", .{@errorName(err)});
                return false;
            },
            else => return err,
        };
        initialized += 1;
        stamps[i] = try listeners[i].stamp();
    }
    try reply(io, "prepared {d} {d}", .{ listeners[0].boundIp().getPort(), listeners[1].boundIp().getPort() });

    // Drive the paused candidate too. The supervisor can exercise the
    // incumbent while this process has the same sockets open and polling.
    var input = [_]std.posix.pollfd{.{ .fd = std.posix.STDIN_FILENO, .events = std.posix.POLL.IN, .revents = 0 }};
    while (true) {
        if (try std.posix.poll(&input, 0) != 0) {
            switch (try command()) {
                'h' => {
                    // The queued-response test holds one SMTP session at
                    // step boundaries, including after the upload FIN.
                    const smtp = &listeners[1];
                    const stats = smtp.stats();
                    if (stats.accepted != 1 or stats.completed != 0 or smtp.activeCount() != 1)
                        return error.ExpectedPendingSmtpSession;
                    try reply(io, "held", .{});
                    if (try command() != 'g') return error.UnexpectedCommand;
                },
                'x' => {
                    var stale = stamps[0];
                    stale[0] ^= 1;
                    if (listeners[0].activate(io, stale)) {
                        return error.StaleStampAccepted;
                    } else |err| switch (err) {
                        error.StampMismatch => try reply(io, "stale", .{}),
                        else => return err,
                    }
                },
                'a' => {
                    for (listeners, stamps) |*listener, stamp| try listener.activate(io, stamp);
                    try reply(io, "active", .{});
                },
                'p' => {
                    for (listeners) |*listener| listener.pause();
                    try reply(io, "paused", .{});
                },
                'o' => {
                    listeners[0].pause();
                    try reply(io, "pop paused", .{});
                },
                'r' => {
                    try listeners[0].activate(io, stamps[0]);
                    try reply(io, "pop active", .{});
                },
                'd' => {
                    for (listeners) |*listener| listener.beginDrain(io);
                    try reply(io, "draining", .{});
                },
                else => return error.UnexpectedCommand,
            }
        }
        for (listeners) |*listener| try listener.step(io, 1);
        if (listeners[0].isDrained() and listeners[1].isDrained()) {
            for (listeners) |*listener| try report(io, listener);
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
    const ipv6 = if (args.next()) |arg| blk: {
        if (!std.mem.eql(u8, arg, "--ipv6")) return error.UnexpectedArgument;
        break :blk true;
    } else false;
    if (args.next() != null) return error.UnexpectedArgument;

    if (!try serve(init, ports, idle, drain, ipv6)) return;
    try reply(init.io, "stopped", .{});
    if (try command() != 'q') return error.UnexpectedCommand;
}
