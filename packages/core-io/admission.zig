const std = @import("std");
const linux = std.os.linux;
const supported = @import("builtin").os.tag == .linux;
const assert = std.debug.assert;

const Request = extern struct {
    magic: [4]u8 = "UAD1".*,
    reserved: [4]u8 = @splat(0),
    target: [16]u8,
    attempt: [8]u8,
    deadline: [8]u8,
};

const Response = extern struct {
    magic: [4]u8,
    status: u8,
    reserved: [3]u8,
    attempt: [8]u8,
};

comptime {
    assert(@sizeOf(Request) == 40 and @offsetOf(Request, "target") == 8);
    assert(@offsetOf(Request, "attempt") == 24 and @offsetOf(Request, "deadline") == 32);
    assert(@sizeOf(Response) == 16 and @offsetOf(Response, "status") == 4);
    assert(@offsetOf(Response, "attempt") == 8);
}

pub fn nowNs() u64 {
    if (!supported) return std.math.maxInt(u64);
    var ts: linux.timespec = undefined;
    if (linux.clock_gettime(.MONOTONIC, &ts) != 0) return std.math.maxInt(u64);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn validateDirectory(dir: []const u8) !void {
    if (!supported) return error.Unsupported;
    if (dir.len == 0 or dir[0] != '/' or std.mem.indexOfScalar(u8, dir, 0) != null)
        return error.InvalidDirectory;
    if (std.mem.trimEnd(u8, dir, "/").len > 107 - "/".len - 32 - ".sock".len)
        return error.InvalidDirectory;
}

fn endpoint(dir: []const u8, target: [16]u8) linux.sockaddr.un {
    var addr = linux.sockaddr.un{ .path = @splat(0) };
    _ = std.fmt.bufPrintSentinel(&addr.path, "{s}/{s}.sock", .{
        std.mem.trimEnd(u8, dir, "/"), std.fmt.bytesToHex(target, .lower),
    }, 0) catch unreachable;
    return addr;
}

fn openControl() !i32 {
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Unavailable;
    return @intCast(rc);
}

/// One exchange per attempt. After a grant, keep this alongside the
/// transferred stream through idle reuse. Close the stream before deinit.
pub const Dial = struct {
    control: i32,
    state: enum { sending, waiting, granted, closed } = .sending,
    request: Request,

    pub fn init(dir: []const u8, target: [16]u8, attempt: u64, deadline_ns: u64) !Dial {
        if (!supported) return error.Unsupported;
        try validateDirectory(dir);
        if (attempt == 0) return error.InvalidAttempt;
        if (nowNs() >= deadline_ns) return error.Timeout;
        const addr = endpoint(dir, target);
        const fd = try openControl();
        errdefer _ = linux.close(fd);
        // Linux AF_UNIX returns EAGAIN on a full listener queue. No
        // connection is pending in that case.
        switch (linux.errno(linux.connect(fd, @ptrCast(&addr), @sizeOf(@TypeOf(addr))))) {
            .SUCCESS => {},
            .AGAIN => return error.Busy,
            else => return error.Unavailable,
        }
        var req = Request{ .target = target, .attempt = undefined, .deadline = undefined };
        std.mem.writeInt(u64, &req.attempt, attempt, .big);
        std.mem.writeInt(u64, &req.deadline, deadline_ns, .big);
        return .{ .control = fd, .request = req };
    }

    pub fn deinit(self: *Dial) void {
        if (supported and self.control >= 0) _ = linux.close(self.control);
        self.control = -1;
        self.state = .closed;
    }

    pub fn assertInvariants(self: *const Dial) void {
        assert((self.control < 0) == (self.state == .closed));
        assert(std.mem.readInt(u64, &self.request.attempt, .big) != 0);
    }

    /// Returns null while pending. A descriptor is transferred exactly once.
    pub fn poll(self: *Dial) !?i32 {
        if (!supported) return error.Unsupported;
        self.assertInvariants();
        if (self.state == .closed or self.state == .granted) return error.Closed;
        errdefer self.deinit();
        const deadline = std.mem.readInt(u64, &self.request.deadline, .big);
        if (nowNs() >= deadline) return error.Timeout;
        if (self.state == .sending) {
            const bytes = std.mem.asBytes(&self.request);
            const rc = linux.sendto(self.control, bytes, bytes.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(rc)) {
                .SUCCESS => if (rc != bytes.len) return error.Disconnected,
                .INTR, .AGAIN => return null,
                else => return error.Disconnected,
            }
            self.state = .waiting;
        }
        const fd = try receive(self.control, self.request.attempt) orelse return null;
        errdefer _ = linux.close(fd);
        self.state = .granted;
        if (self.revoked()) return error.Disconnected;
        if (nowNs() >= deadline) return error.Timeout;
        return fd;
    }

    /// EOF or a second packet both invalidate the grant. Peeking without
    /// a control buffer leaves any unexpected rights with the kernel.
    pub fn revoked(self: *const Dial) bool {
        if (!supported or self.state != .granted) return true;
        var byte: [1]u8 = undefined;
        return linux.errno(linux.recvfrom(self.control, &byte, 1, linux.MSG.PEEK | linux.MSG.DONTWAIT, null, null)) != .AGAIN;
    }
};

fn receive(control: i32, attempt: [8]u8) !?i32 {
    var response: Response = undefined;
    var vec = [_]std.posix.iovec{.{ .base = std.mem.asBytes(&response), .len = @sizeOf(Response) }};
    // This private socket never enables credentials, pidfds or timestamps.
    // Fit exactly one rights header and at most two fds, including padding.
    const Ancillary = extern struct { header: linux.cmsghdr, fds: [2]i32 };
    var ancillary: Ancillary = undefined;
    var msg = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &vec,
        .iovlen = 1,
        .control = &ancillary,
        .controllen = @sizeOf(Ancillary),
        .flags = 0,
    };
    const rc = linux.recvmsg(control, &msg, linux.MSG.CMSG_CLOEXEC | linux.MSG.DONTWAIT);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .AGAIN, .INTR => return null,
        else => return error.Disconnected,
    }
    const header_len = @sizeOf(linux.cmsghdr);
    const socket_level = msg.controllen >= header_len and ancillary.header.level == linux.SOL.SOCKET;
    const rights = socket_level and ancillary.header.type == linux.SCM.RIGHTS;
    const owns_fds = rights or (socket_level and ancillary.header.type == linux.SCM.PIDFD);
    const count = if (owns_fds) (@min(msg.controllen, ancillary.header.len) -| header_len) / @sizeOf(i32) else 0;
    errdefer for (ancillary.fds[0..count]) |fd| {
        _ = linux.close(fd);
    };
    if (msg.flags & linux.MSG.CTRUNC != 0) return error.AncillaryTruncated;
    if (msg.controllen != 0 and (!rights or ancillary.header.len != header_len + @sizeOf(i32))) return error.AncillaryInvalid;
    if (msg.flags & linux.MSG.TRUNC != 0) return error.PayloadTruncated;
    if (rc == 0 and count == 0) return error.Disconnected;
    if (rc != @sizeOf(Response) or !std.mem.eql(u8, &response.magic, "UAR1") or
        !std.mem.allEqual(u8, &response.reserved, 0) or response.status > 4 or
        std.mem.allEqual(u8, &response.attempt, 0)) return error.FrameInvalid;
    if (!std.mem.eql(u8, &response.attempt, &attempt)) return error.AttemptMismatch;
    if ((response.status == 0) != (count == 1)) return error.AncillaryInvalid;
    switch (response.status) {
        0 => {},
        1 => return error.Refused,
        2 => return error.Busy,
        3 => return error.Timeout,
        4 => return error.Unavailable,
        else => unreachable,
    }
    const fd = ancillary.fds[0];
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS or flags & linux.SOCK.NONBLOCK == 0 or
        linux.fcntl(fd, linux.F.GETFD, 0) != linux.FD_CLOEXEC) return error.StreamInvalid;
    var kind: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    if (linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.TYPE, std.mem.asBytes(&kind), &len) != 0 or
        kind != linux.SOCK.STREAM) return error.StreamInvalid;
    var peer: linux.sockaddr.storage = undefined;
    len = @sizeOf(@TypeOf(peer));
    if (linux.getpeername(fd, @ptrCast(&peer), &len) != 0) return error.StreamInvalid;
    return fd;
}

pub const TestProvider = if (@import("builtin").is_test and supported) @import("admission_test.zig").Provider else void;

test {
    if (supported) _ = @import("admission_test.zig");
}
