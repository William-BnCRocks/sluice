const std = @import("std");
const linux = std.os.linux;
const admission = @import("admission.zig");
const testing = std.testing;

const attempt = 0x0102030405060708;
const deadline = 0x2122232425262728;

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var bytes: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, s) catch unreachable;
    return bytes;
}

pub const Provider = struct {
    directory: [64]u8 = @splat(0),
    address: linux.sockaddr.un = .{ .path = @splat(0) },
    target: [16]u8 = hex("101112131415161718191a1b1c1d1e1f"),
    listener: i32 = -1,
    control: i32 = -1,
    stream: i32 = -1,

    pub fn init() !Provider {
        var self = Provider{};
        const path = try std.fmt.bufPrintSentinel(&self.directory, "/tmp/uad-{d}-{x}", .{ linux.getpid(), admission.nowNs() }, 0);
        if (linux.mkdir(path, 0o700) != 0) return error.MkdirFailed;
        errdefer self.deinit();
        _ = try std.fmt.bufPrintSentinel(&self.address.path, "{s}/101112131415161718191a1b1c1d1e1f.sock", .{path}, 0);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
        self.listener = @intCast(rc);
        if (linux.bind(self.listener, @ptrCast(&self.address), @sizeOf(linux.sockaddr.un)) != 0 or
            linux.listen(self.listener, 4) != 0) return error.BindFailed;
        return self;
    }

    pub fn dir(self: *const Provider) []const u8 {
        return std.mem.sliceTo(&self.directory, 0);
    }

    pub fn deinit(self: *Provider) void {
        self.revoke();
        if (self.stream >= 0) _ = linux.close(self.stream);
        if (self.listener >= 0) _ = linux.close(self.listener);
        _ = linux.unlink(@ptrCast(&self.address.path));
        _ = linux.rmdir(@ptrCast(&self.directory));
    }

    pub fn revoke(self: *Provider) void {
        if (self.control >= 0) _ = linux.close(self.control);
        self.control = -1;
    }

    fn request(self: *Provider) ![40]u8 {
        const rc = linux.accept4(self.listener, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.AcceptFailed;
        self.control = @intCast(rc);
        var bytes: [40]u8 = undefined;
        try testing.expectEqual(bytes.len, linux.recvfrom(self.control, &bytes, bytes.len, linux.MSG.TRUNC, null, null));
        return bytes;
    }

    fn pair(self: *Provider, kind: u32) !i32 {
        var fds: [2]i32 = undefined;
        if (linux.socketpair(linux.AF.UNIX, kind | linux.SOCK.CLOEXEC, 0, &fds) != 0) return error.PairFailed;
        self.stream = fds[0];
        return fds[1];
    }

    pub fn grant(self: *Provider) !void {
        const req = try self.request();
        var bytes = hex("55415231000000000102030405060708");
        @memcpy(bytes[8..], req[24..32]);
        const fd = try self.pair(linux.SOCK.STREAM | linux.SOCK.NONBLOCK);
        defer _ = linux.close(fd);
        try self.reply(&bytes, fd, 1);
    }

    fn reply(self: *Provider, bytes: []const u8, fd: i32, count: usize) !void {
        const Rights = extern struct { header: linux.cmsghdr, fds: [8]i32 };
        var rights = Rights{
            .header = .{ .len = @sizeOf(linux.cmsghdr) + count * 4, .level = linux.SOL.SOCKET, .type = linux.SCM.RIGHTS },
            .fds = @splat(fd),
        };
        const vec = [_]std.posix.iovec_const{.{ .base = bytes.ptr, .len = bytes.len }};
        const msg = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &vec,
            .iovlen = 1,
            .control = &rights,
            .controllen = if (count == 0) 0 else rights.header.len,
            .flags = 0,
        };
        try testing.expectEqual(bytes.len, linux.sendmsg(self.control, &msg, linux.MSG.NOSIGNAL));
    }
};

test "admission request and grant, idle retention and revoke" {
    var server = try Provider.init();
    defer server.deinit();
    var dial = try admission.Dial.init(server.dir(), server.target, attempt, deadline);
    defer dial.deinit();
    try testing.expect(try dial.poll() == null);
    try testing.expect(try dial.poll() == null);
    const req = try server.request();
    try testing.expectEqualSlices(u8, &hex("5541443100000000101112131415161718191a1b1c1d1e1f01020304050607082122232425262728"), &req);
    const fd = try server.pair(linux.SOCK.STREAM | linux.SOCK.NONBLOCK);
    defer _ = linux.close(fd);
    try server.reply(&hex("55415231000000000102030405060708"), fd, 1);
    const stream = (try dial.poll()).?;
    defer _ = linux.close(stream);
    try testing.expectError(error.Closed, dial.poll());
    try testing.expect(!dial.revoked());
    try testing.expectEqual(linux.FD_CLOEXEC, linux.fcntl(stream, linux.F.GETFD, 0));
    try testing.expectEqual(1, linux.write(stream, "X", 1));
    var byte: [1]u8 = undefined;
    try testing.expectEqual(1, linux.read(server.stream, &byte, 1));
    try testing.expectEqualStrings("X", &byte);
    server.revoke();
    try testing.expect(dial.revoked());
}

test "admission refusal vectors and strict response framing" {
    const Case = struct { frame: []const u8, count: usize = 1, failure: anyerror };
    const cases = [_]Case{
        .{ .frame = &hex("55415231010000000102030405060708"), .count = 0, .failure = error.Refused },
        .{ .frame = &hex("55415231020000000102030405060708"), .count = 0, .failure = error.Busy },
        .{ .frame = &hex("55415231030000000102030405060708"), .count = 0, .failure = error.Timeout },
        .{ .frame = &hex("55415231040000000102030405060708"), .count = 0, .failure = error.Unavailable },
        .{ .frame = &hex("55415231000000000102030405060708"), .count = 0, .failure = error.AncillaryInvalid },
        .{ .frame = &hex("55415231010000000102030405060708"), .failure = error.AncillaryInvalid },
        .{ .frame = &hex("55415231000000000102030405060708"), .count = 2, .failure = error.AncillaryInvalid },
        .{ .frame = &hex("55415231000000000102030405060708"), .count = 8, .failure = error.AncillaryTruncated },
        .{ .frame = &hex("55415231000000003132333435363738"), .failure = error.AttemptMismatch },
        .{ .frame = &hex("55415231000000000000000000000000"), .failure = error.FrameInvalid },
        .{ .frame = &hex("55415231000100000102030405060708"), .failure = error.FrameInvalid },
        .{ .frame = &hex("55415231050000000102030405060708"), .failure = error.FrameInvalid },
        .{ .frame = &hex("55415232000000000102030405060708"), .failure = error.FrameInvalid },
        .{ .frame = &hex("554152310000000001020304050607"), .failure = error.FrameInvalid },
        .{ .frame = &hex("5541523100000000010203040506070800"), .failure = error.PayloadTruncated },
        .{ .frame = "", .failure = error.FrameInvalid },
    };
    for (cases) |case| {
        var server = try Provider.init();
        defer server.deinit();
        var dial = try admission.Dial.init(server.dir(), server.target, attempt, deadline);
        defer dial.deinit();
        try testing.expect(try dial.poll() == null);
        _ = try server.request();
        const fd = try server.pair(linux.SOCK.STREAM | linux.SOCK.NONBLOCK);
        try server.reply(case.frame, fd, case.count);
        _ = linux.close(fd);
        try testing.expectError(case.failure, dial.poll());
        try testing.expectError(error.Closed, dial.poll());
        // Peer EOF proves every installed duplicate was closed, including
        // those delivered alongside MSG_CTRUNC.
        var byte: [1]u8 = undefined;
        try testing.expectEqual(0, linux.read(server.stream, &byte, 1));
    }
}

test "admission rejects blocking, non-stream and unconnected grants" {
    for ([_]u32{ linux.SOCK.STREAM, linux.SOCK.SEQPACKET | linux.SOCK.NONBLOCK, linux.SOCK.STREAM | linux.SOCK.NONBLOCK }) |kind| {
        var server = try Provider.init();
        defer server.deinit();
        var dial = try admission.Dial.init(server.dir(), server.target, attempt, deadline);
        defer dial.deinit();
        try testing.expect(try dial.poll() == null);
        _ = try server.request();
        const fd: i32 = if (kind == (linux.SOCK.STREAM | linux.SOCK.NONBLOCK))
            @intCast(linux.socket(linux.AF.UNIX, kind | linux.SOCK.CLOEXEC, 0))
        else
            try server.pair(kind);
        defer _ = linux.close(fd);
        try server.reply(&hex("55415231000000000102030405060708"), fd, 1);
        try testing.expectError(error.StreamInvalid, dial.poll());
    }
}

test "admission rejects invalid endpoints, zero attempts and expired deadlines" {
    for ([_][]const u8{ "", "relative", "/a\x00b", "/012345678901234567890123456789012345678901234567890123456789012345678" }) |dir| {
        try testing.expectError(error.InvalidDirectory, admission.validateDirectory(dir));
    }
    try admission.validateDirectory("/01234567890123456789012345678901234567890123456789012345678901234567/");
    try testing.expectError(error.InvalidAttempt, admission.Dial.init("/tmp", @splat(0), 0, deadline));
    try testing.expectError(error.Timeout, admission.Dial.init("/tmp", @splat(0), attempt, admission.nowNs()));
}

test "admission cancels pending, late and already-revoked grants" {
    var rng = std.Random.DefaultPrng.init(0xb48ce3);
    for (0..32) |_| {
        var server = try Provider.init();
        defer server.deinit();
        var dial = try admission.Dial.init(server.dir(), server.target, attempt, deadline);
        defer dial.deinit();
        for (0..rng.random().uintLessThan(u8, 6) + 1) |_| {
            try testing.expect(try dial.poll() == null);
            dial.assertInvariants();
        }
        try server.grant();
        switch (rng.random().uintLessThan(u8, 3)) {
            0 => {
                dial.deinit();
                try testing.expectError(error.Closed, dial.poll());
            },
            1 => {
                std.mem.writeInt(u64, &dial.request.deadline, admission.nowNs(), .big);
                try testing.expectError(error.Timeout, dial.poll());
            },
            else => {
                server.revoke();
                try testing.expectError(error.Disconnected, dial.poll());
            },
        }
        dial.assertInvariants();
        var byte: [1]u8 = undefined;
        try testing.expectEqual(0, linux.read(server.stream, &byte, 1));
    }
}

test "admission release closes the exchange only after the stream owner finishes" {
    var server = try Provider.init();
    defer server.deinit();
    var dial = try admission.Dial.init(server.dir(), server.target, attempt, deadline);
    defer dial.deinit();
    try testing.expect(try dial.poll() == null);
    try server.grant();
    const stream = (try dial.poll()).?;
    _ = linux.close(stream);
    var byte: [1]u8 = undefined;
    try testing.expectEqual(0, linux.read(server.stream, &byte, 1));
    try testing.expectEqual(.AGAIN, linux.errno(linux.read(server.control, &byte, 1)));
    dial.deinit();
    try testing.expectEqual(0, linux.read(server.control, &byte, 1));
}
