//! Bounded reads and writes on the AFD handles used by std.Io.net on Windows.
const std = @import("std");
const windows = std.os.windows;
const nt = windows.ntdll;

pub fn write(io: std.Io, socket: windows.HANDLE, data: []const u8, deadline_ns: ?i96) !usize {
    const buffer = [_]windows.AFD.WSABUF(.@"const"){.{ .buf = data.ptr, .len = @intCast(@min(data.len, std.math.maxInt(u32))) }};
    const info: windows.AFD.SEND_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{},
    };
    return transfer(io, socket, windows.IOCTL.AFD.SEND, std.mem.asBytes(&info), &.{}, deadline_ns);
}

pub fn read(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: ?i96) !usize {
    const buffer = [_]windows.AFD.WSABUF(.@"var"){.{ .buf = data.ptr, .len = @intCast(@min(data.len, std.math.maxInt(u32))) }};
    const info: windows.AFD.RECV_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{ .NORMAL = true },
    };
    return transfer(io, socket, windows.IOCTL.AFD.RECEIVE, std.mem.asBytes(&info), &.{}, deadline_ns);
}

/// Reads only data already queued on a TCP socket with a single reader.
pub fn readAvailable(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: ?i96) !?usize {
    if (data.len == 0) return null;
    var info: windows.AFD.RECEIVE_INFORMATION = undefined;
    const n = try transfer(io, socket, windows.IOCTL.AFD.QUERY_RECEIVE_INFO, &.{}, std.mem.asBytes(&info), deadline_ns);
    if (n != @sizeOf(windows.AFD.RECEIVE_INFORMATION)) return error.SocketIoFailed;
    if (info.BytesAvailable == 0) return null;
    return try read(io, socket, data[0..@min(data.len, info.BytesAvailable)], deadline_ns);
}

fn transfer(io: std.Io, socket: windows.HANDLE, code: windows.CTL_CODE, input: []const u8, output: []u8, deadline_ns: ?i96) !usize {
    try io.checkCancel();
    if (deadline_ns) |dl| if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
    var event: windows.HANDLE = undefined;
    const access: windows.ACCESS_MASK = .{ .STANDARD = .{ .SYNCHRONIZE = true }, .SPECIFIC = .{ .EVENT = .{ .MODIFY_STATE = true } } };
    if (nt.NtCreateEvent(&event, access, null, .Notification, .FALSE) != .SUCCESS) return error.SocketIoFailed;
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
            errdefer {
                // The kernel can still reference the buffers even when cancellation races with completion.
                var cancel: windows.IO_STATUS_BLOCK = undefined;
                _ = nt.NtCancelIoFileEx(socket, &iosb, &cancel);
                if (nt.NtWaitForSingleObject(event, .FALSE, null) != .SUCCESS) unreachable;
            }
            // A native event wakes immediately on completion. Limit each sleep so a
            // std.Io cancellation request is also observed during a long deadline.
            const cancel_interval_ns = 50 * std.time.ns_per_ms;
            while (true) {
                try io.checkCancel();
                const ns = if (deadline_ns) |dl| @min(dl - std.Io.Clock.awake.now(io).nanoseconds, cancel_interval_ns) else cancel_interval_ns;
                if (ns <= 0) return error.ReadTimeout;
                const wait_100ns: i64 = -@as(i64, @intCast(@divTrunc(ns + 99, 100)));
                switch (nt.NtWaitForSingleObject(event, .FALSE, &wait_100ns)) {
                    .SUCCESS => break,
                    .TIMEOUT => continue,
                    else => return error.SocketIoFailed,
                }
            }
        },
        else => return error.SocketIoFailed,
    }
    if (iosb.u.Status != .SUCCESS) return error.SocketIoFailed;
    if (deadline_ns) |dl| if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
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
