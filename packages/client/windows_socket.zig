//! Bounded reads and writes on the AFD handles used by std.Io.net on Windows.
const std = @import("std");
const windows = std.os.windows;
const nt = windows.ntdll;

pub fn write(io: std.Io, socket: windows.HANDLE, data: []const u8, deadline_ns: i96) !usize {
    const buffer = [_]windows.AFD.WSABUF(.@"const"){.{ .buf = data.ptr, .len = @intCast(@min(data.len, std.math.maxInt(u32))) }};
    const info: windows.AFD.SEND_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{},
    };
    return transfer(io, socket, windows.IOCTL.AFD.SEND, std.mem.asBytes(&info), deadline_ns);
}

pub fn read(io: std.Io, socket: windows.HANDLE, data: []u8, deadline_ns: i96) !usize {
    const buffer = [_]windows.AFD.WSABUF(.@"var"){.{ .buf = data.ptr, .len = @intCast(@min(data.len, std.math.maxInt(u32))) }};
    const info: windows.AFD.RECV_INFO = .{
        .BufferArray = &buffer,
        .BufferCount = 1,
        .AfdFlags = .{ .NO_FAST_IO = true, .OVERLAPPED = true },
        .TdiFlags = .{ .NORMAL = true },
    };
    return transfer(io, socket, windows.IOCTL.AFD.RECEIVE, std.mem.asBytes(&info), deadline_ns);
}

fn transfer(io: std.Io, socket: windows.HANDLE, code: windows.CTL_CODE, info: []const u8, deadline_ns: i96) !usize {
    if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return error.ReadTimeout;
    var event: windows.HANDLE = undefined;
    const access: windows.ACCESS_MASK = .{ .STANDARD = .{ .SYNCHRONIZE = true }, .SPECIFIC = .{ .EVENT = .{ .MODIFY_STATE = true } } };
    if (nt.NtCreateEvent(&event, access, null, .Notification, .FALSE) != .SUCCESS) return error.SocketIoFailed;
    defer _ = nt.NtClose(event);

    var iosb: windows.IO_STATUS_BLOCK = undefined;
    switch (nt.NtDeviceIoControlFile(socket, event, null, null, &iosb, code, info.ptr, @intCast(info.len), null, 0)) {
        .SUCCESS => {},
        .PENDING => {
            const ns = deadline_ns - std.Io.Clock.awake.now(io).nanoseconds;
            const wait_100ns: i64 = -@as(i64, @intCast(@divTrunc(@max(ns, 0) + 99, 100)));
            const status = nt.NtWaitForSingleObject(event, .FALSE, &wait_100ns);
            if (status != .SUCCESS) {
                // Keep the buffers and status block alive until this specific I/O completes.
                var cancel: windows.IO_STATUS_BLOCK = undefined;
                _ = nt.NtCancelIoFileEx(socket, &iosb, &cancel);
                if (nt.NtWaitForSingleObject(event, .FALSE, null) != .SUCCESS) unreachable;
                if (status == .TIMEOUT) return error.ReadTimeout;
                return error.SocketIoFailed;
            }
        },
        else => return error.SocketIoFailed,
    }
    if (iosb.u.Status != .SUCCESS) return error.SocketIoFailed;
    if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return error.ReadTimeout;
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

    const read_deadline = std.Io.Clock.awake.now(io).nanoseconds + 40 * std.time.ns_per_ms;
    try std.testing.expectError(error.ReadTimeout, read(io, peer.socket.handle, &bytes, read_deadline));
    try std.testing.expectEqual(1, try write(io, stream.socket.handle, "b", deadline));
    try std.testing.expectEqual(1, try read(io, peer.socket.handle, &bytes, deadline));
    try std.testing.expectEqual(@as(u8, 'b'), bytes[0]);

    const block: [128 * 1024]u8 = @splat(1);
    const write_deadline = std.Io.Clock.awake.now(io).nanoseconds + 100 * std.time.ns_per_ms;
    for (0..1024) |_| {
        _ = write(io, stream.socket.handle, &block, write_deadline) catch |err| {
            try std.testing.expectEqual(error.ReadTimeout, err);
            return;
        };
    }
    return error.ExpectedTimeout;
}
