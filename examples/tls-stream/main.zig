//! Terminate TLS on Linux loopback and relay plaintext TCP to a local service.

const std = @import("std");
const ingress = @import("sluice").ingress;
const Listener = ingress.tls_stream.Listener(32);

fn load(listener: *Listener, io: std.Io, config: ingress.tls_stream.Config, path: []const u8) !void {
    var chain: [16 * 1024]u8 = undefined;
    var key: [8 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &chain);
    defer std.crypto.secureZero(u8, &key);

    const parts = blk: {
        // One extra byte distinguishes an oversized file from an exact fit.
        var raw: [32 * 1024 + 1]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw);
        const pem = try std.Io.Dir.cwd().readFile(io, path, &raw);
        if (pem.len == raw.len) return error.BundleTooLarge;
        break :blk try ingress.sni_control.splitPemBundle(pem, &chain, &key);
    };
    try listener.initInPlace(io, config, null, parts.chain, parts.key);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var port: ?u16 = null;
    var upstream_port: ?u16 = null;
    var sni_host: ?[]const u8 = null;
    var bundle: ?[]const u8 = null;
    var min_version: ?[]const u8 = null;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help")) {
            std.debug.print("tls-stream --port PORT --upstream-port PORT --sni-host HOST --bundle PATH [--tls-min-version 1.2|1.3]\n", .{});
            return;
        }
        const value = args.next() orelse return error.MissingOptionValue;
        if (value.len == 0 or std.mem.startsWith(u8, value, "--")) return error.MissingOptionValue;
        if (std.mem.eql(u8, arg, "--port")) {
            port = std.fmt.parseUnsigned(u16, value, 10) catch return error.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--upstream-port")) {
            upstream_port = std.fmt.parseUnsigned(u16, value, 10) catch return error.InvalidUpstreamPort;
            if (upstream_port == 0) return error.InvalidUpstreamPort;
        } else if (std.mem.eql(u8, arg, "--sni-host")) {
            sni_host = value;
        } else if (std.mem.eql(u8, arg, "--bundle")) {
            bundle = value;
        } else if (std.mem.eql(u8, arg, "--tls-min-version")) {
            min_version = value;
        } else return error.UnknownOption;
    }

    const config = ingress.tls_stream.Config{
        .name = "tls-stream",
        .listen = .{ .ip4 = .loopback(port orelse return error.MissingPort) },
        .upstream = .{ .ip4 = .loopback(upstream_port orelse return error.MissingUpstreamPort) },
        .sni_host = sni_host orelse return error.MissingSniHost,
        .tls_min_version = try ingress.parseTlsMinVersion(min_version orelse "1.3"),
    };

    // Keep shutdown signals blocked until exit. Only the owner drives the listener.
    var mask = std.posix.sigemptyset();
    std.posix.sigaddset(&mask, .INT);
    std.posix.sigaddset(&mask, .TERM);
    std.posix.sigprocmask(std.posix.SIG.BLOCK, &mask, null);
    const fd = try std.posix.signalfd(-1, &mask, std.os.linux.SFD.CLOEXEC);
    defer _ = std.os.linux.close(fd);
    var signals = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};

    const listener = try std.heap.page_allocator.create(Listener);
    defer std.heap.page_allocator.destroy(listener);
    try load(listener, io, config, bundle orelse return error.MissingBundle);
    defer listener.deinit(io);
    try listener.activate(io, try listener.stamp());
    std.debug.print("tls-stream listening on 127.0.0.1:{d}\n", .{listener.boundIp().getPort()});

    while (try std.posix.poll(&signals, 0) == 0) try listener.step(io, 100);
    listener.beginDrain(io);
    while (!listener.isDrained()) try listener.step(io, 100);
}
