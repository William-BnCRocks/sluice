//! Bounded reads and writes on the AFD handles used by std.Io.net on Windows.
const std = @import("std");
const windows = std.os.windows;
const nt = windows.ntdll;
const core_io = @import("core_io");
const ResponseProbe = @import("upload.zig").ResponseProbe;

extern "ntdll" fn NtWaitForMultipleObjects(count: u32, handles: [*]const windows.HANDLE, wait_type: windows.WAIT_TYPE, alertable: windows.BOOLEAN, timeout: *const i64) callconv(.winapi) windows.NTSTATUS;

pub const DeadlineProvider = struct {
    ctx: *const anyopaque,
    getFn: *const fn (ctx: *const anyopaque) ?i96,

    pub fn current(self: DeadlineProvider) ?i96 {
        return self.getFn(self.ctx);
    }
};

fn minDeadline(a: ?i96, b: ?i96) ?i96 {
    if (a) |da| {
        if (b) |db| return @min(da, db);
        return da;
    }
    return b;
}

fn resolveDeadline(base_deadline_ns: ?i96, dynamic_deadline: ?DeadlineProvider) ?i96 {
    if (dynamic_deadline) |dp| {
        return minDeadline(base_deadline_ns, dp.current());
    }
    return base_deadline_ns;
}

pub fn write(io: std.Io, socket: windows.HANDLE, data: []const u8, deadline_ns: ?i96) !usize {
    return send(io, socket, data, deadline_ns, null, null, null);
}

pub fn writeWithCancel(io: std.Io, socket: windows.HANDLE, data: []const u8, deadline_ns: ?i96, cancel: ?*const core_io.CancelToken) !usize {
    return send(io, socket, data, deadline_ns, null, null, cancel);
}

/// While a send is blocked, the probe drains readable response bytes.
pub fn writeWatching(io: std.Io, socket: windows.HANDLE, data: []const u8, deadline_ns: ?i96, probe: ResponseProbe) !usize {
    return send(io, socket, data, deadline_ns, null, probe, null);
}

pub fn writeWatchingWithCancel(
    io: std.Io,
    socket: windows.HANDLE,
    data: []const u8,
    deadline_ns: ?i96,
    dynamic_deadline: ?DeadlineProvider,
    probe: ResponseProbe,
    cancel: ?*const core_io.CancelToken,
) !usize {
    return send(io, socket, data, deadline_ns, dynamic_deadline, probe, cancel);
}

fn send(
    io: std.Io,
    socket: windows.HANDLE,
    data: []const u8,
    deadline_ns: ?i96,
    dynamic_deadline: ?DeadlineProvider,
    probe: ?ResponseProbe,
    cancel: ?*const core_io.CancelToken,
) !usize {
    const buffer = [_]windows.AFD.WSABUF(.@"const"){.{ .buf = data.ptr, .len = @intCast(@min(data.len, std.math.maxInt(u32))) }};
    const info: windows.AFD.SEND_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{},
    };
    return transfer(io, socket, windows.IOCTL.AFD.SEND, std.mem.asBytes(&info), &.{}, deadline_ns, dynamic_deadline, probe, cancel);
}

pub fn read(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: ?i96) !usize {
    return readWithCancel(io, socket, data, deadline_ns, null);
}

pub fn readWithCancel(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: ?i96, cancel: ?*const core_io.CancelToken) !usize {
    const buffer = [_]windows.AFD.WSABUF(.@"var"){.{ .buf = data.ptr, .len = @intCast(@min(data.len, std.math.maxInt(u32))) }};
    const info: windows.AFD.RECV_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{ .NORMAL = true },
    };
    return transfer(io, socket, windows.IOCTL.AFD.RECEIVE, std.mem.asBytes(&info), &.{}, deadline_ns, null, null, cancel);
}

/// Reads only data already queued on a TCP socket with a single reader.
pub fn readAvailable(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: ?i96) !?usize {
    return readAvailableWithCancel(io, socket, data, deadline_ns, null);
}

pub fn readAvailableWithCancel(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: ?i96, cancel: ?*const core_io.CancelToken) !?usize {
    if (data.len == 0) return null;
    var info: windows.AFD.RECEIVE_INFORMATION = undefined;
    const n = try transfer(io, socket, windows.IOCTL.AFD.QUERY_RECEIVE_INFO, &.{}, std.mem.asBytes(&info), deadline_ns, null, null, cancel);
    if (n != @sizeOf(windows.AFD.RECEIVE_INFORMATION)) return error.SocketIoFailed;
    if (info.BytesAvailable == 0) return null;
    return try readWithCancel(io, socket, data[0..@min(data.len, info.BytesAvailable)], deadline_ns, cancel);
}

fn createEvent() !windows.HANDLE {
    var event: windows.HANDLE = undefined;
    const access: windows.ACCESS_MASK = .{ .STANDARD = .{ .SYNCHRONIZE = true }, .SPECIFIC = .{ .EVENT = .{ .MODIFY_STATE = true } } };
    if (nt.NtCreateEvent(&event, access, null, .Notification, .FALSE) != .SUCCESS) return error.SocketIoFailed;
    return event;
}

fn cancelAndWait(socket: windows.HANDLE, iosb: *windows.IO_STATUS_BLOCK, event: windows.HANDLE) void {
    // The kernel can still reference the buffers even when cancellation races with completion.
    var cancel: windows.IO_STATUS_BLOCK = undefined;
    _ = nt.NtCancelIoFileEx(socket, iosb, &cancel);
    if (nt.NtWaitForSingleObject(event, .FALSE, null) != .SUCCESS) unreachable;
}

fn waitForEvent(io: std.Io, events: []const windows.HANDLE, deadline_ns: ?i96, cancel: ?*const core_io.CancelToken) !usize {
    // Native events wake immediately on completion. Bound the sleep for std.Io and CancelToken cancellation.
    const cancel_interval_ns = 25 * std.time.ns_per_ms;
    while (true) {
        try core_io.poller.checkCanceled(io, cancel);
        const ns: i96 = if (deadline_ns) |dl| blk: {
            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (now_ns >= dl) return error.ReadTimeout;
            break :blk @min(dl - now_ns, cancel_interval_ns);
        } else cancel_interval_ns;
        if (ns <= 0) return error.ReadTimeout;
        const wait_100ns: i64 = -@as(i64, @intCast(@divTrunc(ns + 99, 100)));
        const status = if (events.len == 1)
            nt.NtWaitForSingleObject(events[0], .FALSE, &wait_100ns)
        else
            NtWaitForMultipleObjects(@intCast(events.len), events.ptr, .Any, .FALSE, &wait_100ns);
        switch (status) {
            .SUCCESS => return 0,
            .WAIT_1 => return 1,
            .TIMEOUT => continue,
            else => return error.SocketIoFailed,
        }
    }
}

fn isSignaled(event: windows.HANDLE) !bool {
    return switch (nt.NtWaitForSingleObject(event, .FALSE, &0)) {
        .SUCCESS => true,
        .TIMEOUT => false,
        else => error.SocketIoFailed,
    };
}

fn waitForSend(
    io: std.Io,
    socket: windows.HANDLE,
    send_event: windows.HANDLE,
    base_deadline_ns: ?i96,
    dynamic_deadline: ?DeadlineProvider,
    probe: ResponseProbe,
    cancel: ?*const core_io.CancelToken,
) !void {
    var byte: [1]u8 = undefined;
    const buffer = [_]windows.AFD.WSABUF(.@"var"){.{ .buf = &byte, .len = 1 }};
    const peek: windows.AFD.RECV_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{ .NORMAL = true, .PEEK = true },
    };
    while (!(try isSignaled(send_event))) {
        const read_event = try createEvent();
        defer _ = nt.NtClose(read_event);
        var iosb: windows.IO_STATUS_BLOCK = undefined;
        const cur_dl = resolveDeadline(base_deadline_ns, dynamic_deadline);
        switch (nt.NtDeviceIoControlFile(socket, read_event, null, null, &iosb, windows.IOCTL.AFD.RECEIVE, &peek, @sizeOf(@TypeOf(peek)), null, 0)) {
            .SUCCESS => {},
            .PENDING => {
                errdefer cancelAndWait(socket, &iosb, read_event);
                // A completed send leaves the response for the ordinary post-send reader.
                if (try waitForEvent(io, &.{ send_event, read_event }, cur_dl, cancel) == 0) {
                    cancelAndWait(socket, &iosb, read_event);
                    return;
                }
            },
            else => return error.SocketIoFailed,
        }
        // The send may also have completed during a synchronous peek.
        if (try isSignaled(send_event)) return;
        if (iosb.u.Status != .SUCCESS) return error.SocketIoFailed;
        if (iosb.Information == 0) return error.Incomplete;
        probe.check() catch |err| {
            // An interim head can wake the peek before the peer drains the final
            // send. If a success arrives during the probe, report the completed
            // byte count first. The HTTP reader retains the final head.
            if (err == error.IncompleteUpload and try isSignaled(send_event)) return;
            return err;
        };
        try core_io.poller.checkCanceled(io, cancel);
        if (resolveDeadline(base_deadline_ns, dynamic_deadline)) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
        }
    }
}

fn transfer(
    io: std.Io,
    socket: windows.HANDLE,
    code: windows.CTL_CODE,
    input: []const u8,
    output: []u8,
    base_deadline_ns: ?i96,
    dynamic_deadline: ?DeadlineProvider,
    probe: ?ResponseProbe,
    cancel: ?*const core_io.CancelToken,
) !usize {
    try core_io.poller.checkCanceled(io, cancel);
    const start_dl = resolveDeadline(base_deadline_ns, dynamic_deadline);
    if (start_dl) |dl| if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
    const event = try createEvent();
    defer _ = nt.NtClose(event);

    var iosb: windows.IO_STATUS_BLOCK = undefined;
    switch (nt.NtDeviceIoControlFile(
        socket,
        event,
        null,
        null,
        &iosb,
        code,
        if (input.len == 0) null else input.ptr,
        @intCast(input.len),
        if (output.len == 0) null else output.ptr,
        @intCast(output.len),
    )) {
        .SUCCESS => {},
        .PENDING => {
            errdefer cancelAndWait(socket, &iosb, event);
            if (probe) |watch| {
                try waitForSend(io, socket, event, base_deadline_ns, dynamic_deadline, watch, cancel);
            } else _ = try waitForEvent(io, &.{event}, start_dl, cancel);
        },
        else => return error.SocketIoFailed,
    }
    if (iosb.u.Status != .SUCCESS) return error.SocketIoFailed;
    if (resolveDeadline(base_deadline_ns, dynamic_deadline)) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
    }
    return iosb.Information;
}

test "bounded Windows TCP operations transfer bytes and cancel a pending read and write" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const peer = try listener.accept(io);
    defer peer.close(io);
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    var bytes: [32]u8 = undefined;
    try std.testing.expectEqual(1, try write(io, stream.socket.handle, "a", deadline));
    try std.testing.expectEqual(1, try read(io, peer.socket.handle, &bytes, deadline));
    try std.testing.expectEqual(@as(u8, 'a'), bytes[0]);

    try std.testing.expectEqual(@as(?usize, null), try readAvailable(io, peer.socket.handle, &bytes, deadline));
    try std.testing.expectEqual(2, try write(io, stream.socket.handle, "xy", deadline));
    while (try readAvailable(io, peer.socket.handle, bytes[0..1], deadline) == null) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expectEqual(@as(u8, 'x'), bytes[0]);
    while (try readAvailable(io, peer.socket.handle, &bytes, deadline) == null) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expectEqual(@as(u8, 'y'), bytes[0]);
    try std.testing.expectEqual(@as(?usize, null), try readAvailable(io, peer.socket.handle, &bytes, null));

    const read_deadline = std.Io.Clock.awake.now(io).nanoseconds + 40 * std.time.ns_per_ms;
    try std.testing.expectError(error.ReadTimeout, read(io, peer.socket.handle, &bytes, read_deadline));
    try std.testing.expectEqual(1, try write(io, stream.socket.handle, "b", deadline));
    try std.testing.expectEqual(1, try read(io, peer.socket.handle, &bytes, deadline));
    try std.testing.expectEqual(@as(u8, 'b'), bytes[0]);

    const WriteProbe = struct {
        threadlocal var checks: usize = 0;

        fn checkCancel(userdata: ?*anyopaque) std.Io.Cancelable!void {
            checks += 1;
            return std.testing.io.vtable.checkCancel(userdata);
        }
    };
    var write_vtable = io.vtable.*;
    write_vtable.checkCancel = WriteProbe.checkCancel;
    const write_io: std.Io = .{ .userdata = io.userdata, .vtable = &write_vtable };
    const block: [128 * 1024]u8 = @splat(1);
    for (0..1024) |_| {
        WriteProbe.checks = 0;
        const write_deadline = std.Io.Clock.awake.now(io).nanoseconds + 500 * std.time.ns_per_ms;
        _ = write(write_io, stream.socket.handle, &block, write_deadline) catch |err| {
            try std.testing.expectEqual(error.ReadTimeout, err);
            // One check precedes submission. Two more require a pending send
            // whose native event wait timed out and re-entered the wait loop.
            try std.testing.expect(WriteProbe.checks >= 3);
            return;
        };
    }
    return error.ExpectedTimeout;
}

test "external cancellation drains a Windows socket read before the next read" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const peer = try listener.accept(io);
    defer peer.close(io);

    var started: std.Io.Event = .unset;
    var blocked = try io.concurrent(struct {
        fn readOne(task_io: std.Io, socket: windows.HANDLE, ready: *std.Io.Event) !usize {
            var byte: [1]u8 = undefined;
            const deadline = std.Io.Clock.awake.now(task_io).nanoseconds + 10 * std.time.ns_per_s;
            ready.set(task_io);
            return read(task_io, socket, &byte, deadline);
        }
    }.readOne, .{ io, peer.socket.handle, &started });
    defer _ = blocked.cancel(io) catch {};
    try started.wait(io);
    try io.sleep(.fromMilliseconds(75), .awake);
    const cancel_start = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.Canceled, blocked.cancel(io));
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - cancel_start < 3 * std.time.ns_per_s);

    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(1, try write(io, stream.socket.handle, "z", deadline));
    try std.testing.expectEqual(1, try read(io, peer.socket.handle, &byte, deadline));
    try std.testing.expectEqual(@as(u8, 'z'), byte[0]);
}

test "a Windows peer can reject a pending upload without draining its receive buffer" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const peer = try listener.accept(io);
    defer peer.close(io);

    const Case = struct {
        const reply = "HTTP/1.1 413 Rejected\r\n\r\n";
        client: windows.HANDLE,
        peer: windows.HANDLE,
        checks: usize = 0,
        sent: anyerror!usize = 0,
        received: [reply.len]u8 = undefined,
        used: usize = 0,

        fn now(_: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
            return clock.now(std.testing.io);
        }

        fn checkCancel(userdata: ?*anyopaque) std.Io.Cancelable!void {
            try std.testing.io.checkCancel();
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            self.checks += 1;
            // Send the rejection only after the watched send has slept through a native wait.
            if (self.checks == 3)
                self.sent = write(std.testing.io, self.peer, reply, std.Io.Clock.awake.now(std.testing.io).nanoseconds + std.time.ns_per_s);
        }

        fn checkResponse(context: *anyopaque) !void {
            const self: *@This() = @ptrCast(@alignCast(context));
            const n = (try readAvailable(std.testing.io, self.client, self.received[self.used..], null)) orelse return;
            self.used += n;
            if (self.used == reply.len) return error.EarlyResponse;
        }
    };
    var case: Case = .{ .client = stream.socket.handle, .peer = peer.socket.handle };
    var vtable = std.Io.failing.vtable.*;
    vtable.now = Case.now;
    vtable.checkCancel = Case.checkCancel;
    const watched_io: std.Io = .{ .userdata = &case, .vtable = &vtable };
    const block: [128 * 1024]u8 = @splat('u');
    for (0..1024) |_| {
        case.checks = 0;
        const deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        _ = writeWatching(watched_io, case.client, &block, deadline, .{ .ctx = &case, .checkFn = Case.checkResponse }) catch |err| {
            try std.testing.expectEqual(Case.reply.len, try case.sent);
            try std.testing.expectEqual(error.EarlyResponse, err);
            try std.testing.expectEqualStrings(Case.reply, case.received[0..case.used]);
            return;
        };
    }
    return error.ExpectedEarlyResponse;
}

test "Windows accounts for a send completed while inspecting an interim response" {
    if (comptime @import("builtin").os.tag != .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const peer = try listener.accept(io);
    defer peer.close(io);

    const event = try createEvent();
    defer _ = nt.NtClose(event);
    const Probe = struct {
        event: windows.HANDLE,
        checked: bool = false,

        fn check(ctx: *anyopaque) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.checked = true;
            // Model the kernel completing the send just as the final head is parsed.
            if (nt.NtSetEvent(self.event, null) != .SUCCESS) return error.SocketIoFailed;
            return error.IncompleteUpload;
        }
    };
    var probe: Probe = .{ .event = event };
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    try std.testing.expectEqual(1, try write(io, peer.socket.handle, "H", deadline));
    try waitForSend(io, stream.socket.handle, event, deadline, null, .{ .ctx = &probe, .checkFn = Probe.check }, null);
    try std.testing.expect(probe.checked);
}
