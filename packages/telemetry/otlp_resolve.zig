//! Supervised collector name resolution for the OTLP exporter.
//!
//! The system resolver may block without honoring cancellation, so the
//! exporter never resolves a collector name in process. On a cache miss it
//! starts a short-lived helper process from a configured argv, normally the
//! server's own executable with a private subcommand. The helper runs the
//! normal system host lookup and writes a bounded address list to stdout.
//! The parent reads the list under the attempt deadline, then kills and reaps
//! the helper before `Resolver.lookup` returns, also on error and
//! cancellation. The helper also exits by itself once the lifetime it was
//! given has passed, which bounds a helper whose parent died unexpectedly.
//!
//! Helper output is one address per line, IPv4 dotted decimal or IPv6 text
//! without brackets or scope, followed by the line `end`.

const std = @import("std");
const builtin = @import("builtin");
const IpAddress = std.Io.net.IpAddress;
const HostName = std.Io.net.HostName;
const Child = std.process.Child;

pub const addresses_max = 8;
/// Longest address line: 39 bytes of IPv6 text plus the newline.
pub const address_text_max = 39;
pub const output_bytes_max = addresses_max * (address_text_max + 1) + "end\n".len;
/// The system lookup reports no TTL, so a resolved list is reused for this
/// fixed age unless a connection to it fails first.
pub const cache_ms = 30_000;
/// Most argv entries before the host and lifetime arguments.
pub const command_args_max = 6;
/// Exit status of a helper whose lifetime ran out.
const exit_expired = 3;

pub const Addresses = struct {
    items: [addresses_max]IpAddress = undefined,
    len: u8 = 0,

    pub fn one(address: IpAddress) Addresses {
        var out: Addresses = .{};
        out.add(address);
        return out;
    }

    pub fn slice(self: *const Addresses) []const IpAddress {
        return self.items[0..self.len];
    }

    /// Appends `address` unless it is already listed or the list is full.
    fn add(self: *Addresses, address: IpAddress) void {
        if (self.len == addresses_max) return;
        for (self.slice()) |*known| if (known.eql(&address)) return;
        self.items[self.len] = address;
        self.len += 1;
    }

    /// Alternates address families, starting with the family listed first
    /// and keeping the lookup order within each family (RFC 8305 section 4).
    fn interleave(self: *Addresses) void {
        var first: Addresses = .{};
        var other: Addresses = .{};
        for (self.slice()) |address| {
            if (@as(IpAddress.Family, address) == @as(IpAddress.Family, self.items[0])) first.add(address) else other.add(address);
        }
        self.len = 0;
        for (0..addresses_max) |i| {
            if (i < first.len) self.add(first.items[i]);
            if (i < other.len) self.add(other.items[i]);
        }
    }
};

/// Writes `address` without port, brackets or IPv6 scope.
pub fn writeText(address: IpAddress, w: *std.Io.Writer) std.Io.Writer.Error!void {
    switch (address) {
        .ip4 => |a| try w.print("{d}.{d}.{d}.{d}", .{ a.bytes[0], a.bytes[1], a.bytes[2], a.bytes[3] }),
        .ip6 => |a| try w.print("{f}", .{std.Io.net.Ip6Address.Unresolved{ .bytes = a.bytes, .interface_name = null }}),
    }
}

fn writeOutput(addresses: *const Addresses, w: *std.Io.Writer) std.Io.Writer.Error!void {
    for (addresses.slice()) |address| {
        try writeText(address, w);
        try w.writeByte('\n');
    }
    try w.writeAll("end\n");
}

/// Parses complete helper output. Addresses carry port 0, families interleaved.
pub fn parseOutput(text: []const u8) error{MalformedResolverOutput}!Addresses {
    if (text.len > output_bytes_max) return error.MalformedResolverOutput;
    var out: Addresses = .{};
    var rest = text;
    while (true) {
        const nl = std.mem.indexOfScalar(u8, rest, '\n') orelse return error.MalformedResolverOutput;
        const line = rest[0..nl];
        rest = rest[nl + 1 ..];
        if (std.mem.eql(u8, line, "end")) break;
        if (out.len == addresses_max) return error.MalformedResolverOutput;
        out.add(IpAddress.parse(line, 0) catch return error.MalformedResolverOutput);
    }
    if (rest.len != 0 or out.len == 0) return error.MalformedResolverOutput;
    out.interleave();
    return out;
}

/// Helper process body: resolves `host` with the system lookup and writes
/// the address list to stdout. Exits without output once `lifetime_ms`
/// (decimal milliseconds) has passed.
pub fn helperMain(io: std.Io, host: []const u8, lifetime_ms: []const u8) !void {
    HostName.validate(host) catch return error.InvalidResolverArguments;
    const lifetime = std.fmt.parseInt(u32, lifetime_ms, 10) catch return error.InvalidResolverArguments;
    var watchdog = try io.concurrent(expire, .{ io, lifetime });
    defer watchdog.cancel(io);
    const found = try lookupSystem(io, .{ .bytes = host });
    var buf: [output_bytes_max]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    try writeOutput(&found, &stdout.interface);
    try stdout.interface.flush();
}

fn expire(io: std.Io, lifetime_ms: u32) void {
    io.sleep(.fromMilliseconds(lifetime_ms), .awake) catch return;
    // Skip exit handlers: the lookup may still hold resolver locks.
    if (builtin.os.tag == .linux) std.os.linux.exit_group(exit_expired);
    std.process.exit(exit_expired);
}

fn lookupSystem(io: std.Io, host: HostName) !Addresses {
    var results: [32]HostName.LookupResult = undefined;
    var queue: std.Io.Queue(HostName.LookupResult) = .init(&results);
    var future = io.async(HostName.lookup, .{ host, io, &queue, .{ .port = 0 } });
    defer future.cancel(io) catch {};
    var out: Addresses = .{};
    while (queue.getOne(io)) |result| switch (result) {
        .address => |address| out.add(address),
        .canonical_name => {},
    } else |err| switch (err) {
        error.Canceled => |e| return e,
        error.Closed => try future.await(io),
    }
    if (out.len == 0) return error.UnknownHostName;
    return out;
}

/// Parent side: a fixed-age cache of one host's addresses, refilled by at most
/// one helper process at a time. Not thread-safe; owned by the export worker.
pub const Resolver = struct {
    /// Helper argv before the host and lifetime arguments, 1 to
    /// `command_args_max` entries. Must outlive the resolver.
    command: []const []const u8,
    cached: Addresses = .{},
    /// Null when `cached` must be refreshed before use.
    fresh_until: ?std.Io.Clock.Timestamp = null,
    /// Helpers started so far.
    launches: u32 = 0,
    /// The most recent helper; reaped before `lookup` returns.
    last_pid: ?Child.Id = null,

    /// Returns the cached addresses, or runs one helper bounded by `deadline`.
    pub fn lookup(self: *Resolver, io: std.Io, host: []const u8, deadline: std.Io.Clock.Timestamp) !Addresses {
        if (self.fresh_until) |until| {
            if (until.durationFromNow(io).raw.nanoseconds > 0) return self.cached;
        }
        self.fresh_until = null;
        const found = try self.launch(io, host, deadline);
        self.cached = found;
        self.fresh_until = .fromNow(io, .{ .raw = .fromMilliseconds(cache_ms), .clock = .awake });
        return found;
    }

    /// Forces the next `lookup` to start a helper, e.g. after a failed connect.
    pub fn invalidate(self: *Resolver) void {
        self.fresh_until = null;
    }

    fn launch(self: *Resolver, io: std.Io, host: []const u8, deadline: std.Io.Clock.Timestamp) !Addresses {
        std.debug.assert(self.command.len >= 1 and self.command.len <= command_args_max);
        const left_ms = @max(1, deadline.durationFromNow(io).raw.toMilliseconds());
        var lifetime_buf: [10]u8 = undefined;
        const lifetime = std.fmt.bufPrint(&lifetime_buf, "{d}", .{@min(left_ms, std.math.maxInt(u32))}) catch unreachable;
        var argv: [command_args_max + 2][]const u8 = undefined;
        const n = self.command.len;
        @memcpy(argv[0..n], self.command);
        argv[n] = host;
        argv[n + 1] = lifetime;

        self.launches += 1;
        var child = try std.process.spawn(io, .{ .argv = argv[0 .. n + 2], .stdin = .ignore, .stdout = .pipe, .stderr = .ignore });
        self.last_pid = child.id;
        defer terminate(io, &child);
        // One byte of slack detects output beyond the bound.
        var buf: [output_bytes_max + 1]u8 = undefined;
        var len: usize = 0;
        while (len < buf.len) {
            var vec = [_][]u8{buf[len..]};
            len += child.stdout.?.readStreaming(io, &vec) catch |err| switch (err) {
                error.EndOfStream => break,
                else => |e| return e,
            };
        }
        return parseOutput(buf[0..len]);
    }
};

/// Ends and reaps the helper whether or not it already exited. Uncancelable.
fn terminate(io: std.Io, child: *Child) void {
    // `Child.kill` sends SIGTERM and then waits; SIGKILL first so the wait
    // cannot depend on the helper's signal handling.
    if (builtin.os.tag != .windows) std.posix.kill(child.id.?, .KILL) catch {};
    child.kill(io);
}

/// True once `pid` has been reaped and no longer names a process.
pub fn processGone(pid: Child.Id) bool {
    return std.posix.errno(std.posix.system.kill(pid, @fromBackingInt(@intCast(0)))) == .SRCH;
}

test "helper output round-trips IPv4 and IPv6 and alternates families" {
    var found: Addresses = .{};
    for ([_][]const u8{ "2001:db8::1", "2001:db8::2", "192.0.2.1", "::ffff:192.0.2.9", "192.0.2.1", "198.51.100.7" }) |text| {
        found.add(try IpAddress.parse(text, 53));
    }
    try std.testing.expectEqual(@as(u8, 5), found.len);
    var buf: [output_bytes_max]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeOutput(&found, &w);
    try std.testing.expectEqualStrings("2001:db8::1\n2001:db8::2\n192.0.2.1\n::ffff:192.0.2.9\n198.51.100.7\nend\n", w.buffered());

    const parsed = try parseOutput(w.buffered());
    var text: [128]u8 = undefined;
    var tw: std.Io.Writer = .fixed(&text);
    for (parsed.slice()) |address| {
        try std.testing.expectEqual(@as(u16, 0), address.getPort());
        try writeText(address, &tw);
        try tw.writeByte(' ');
    }
    try std.testing.expectEqualStrings("2001:db8::1 192.0.2.1 2001:db8::2 198.51.100.7 ::ffff:192.0.2.9 ", tw.buffered());

    const v4 = try parseOutput("127.0.0.1\nend\n");
    try std.testing.expectEqual(@as(u8, 1), v4.len);

    var full: [output_bytes_max]u8 = undefined;
    var fw: std.Io.Writer = .fixed(&full);
    for (0..addresses_max) |_| try fw.writeAll("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff1\n");
    try fw.writeAll("end\n");
    try std.testing.expectEqual(output_bytes_max, fw.buffered().len);
    try std.testing.expectEqual(@as(u8, 1), (try parseOutput(fw.buffered())).len);
}

test "malformed, empty and oversized helper output is rejected" {
    var many: [output_bytes_max + 16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&many);
    for (0..addresses_max + 1) |i| try w.print("10.0.0.{d}\n", .{i});
    try w.writeAll("end\n");
    for ([_][]const u8{
        "",
        "end\n",
        "end",
        "127.0.0.1\n",
        "127.0.0.1\nend",
        "127.0.0.1\nend\n\n",
        "127.0.0.1\nend\n127.0.0.2\n",
        " 127.0.0.1\nend\n",
        "127.0.0.1:80\nend\n",
        "[::1]\nend\n",
        "fe80::1%eth0\nend\n",
        "localhost\nend\n",
        "127.0.0.1\r\nend\n",
        w.buffered(),
    }) |text| try std.testing.expectError(error.MalformedResolverOutput, parseOutput(text));
}
