//! poller_test: Unit and loopback readiness tests for `core_io.poller`.

const std = @import("std");
const builtin = @import("builtin");
const poller = @import("poller.zig");
const is_windows = builtin.os.tag == .windows;
const has_bsd_sockaddr_len = !is_windows and @hasField(std.posix.sockaddr, "len");
const native_endian = builtin.cpu.arch.endian();
const win_af_inet: i32 = 2;
const win_af_inet6: i32 = 23;
const native_af_inet: u16 = if (is_windows) @intCast(win_af_inet) else @intCast(std.posix.AF.INET);
const native_af_inet6: u16 = if (is_windows) @intCast(win_af_inet6) else @intCast(std.posix.AF.INET6);
const win_wsaeintr: i32 = 10004;
const win_wsaebadf: i32 = 10009;
const win_wsaeacces: i32 = 10013;
const win_wsaefault: i32 = 10014;
const win_wsaeinval: i32 = 10022;
const win_wsaemfile: i32 = 10024;
const win_wsaewouldblock: i32 = 10035;
const win_wsaeinprogress: i32 = 10036;
const win_wsaenotsock: i32 = 10038;
const win_wsaeopnotsupp: i32 = 10045;
const win_wsaenetdown: i32 = 10050;
const win_wsaeconnreset: i32 = 10054;
const win_wsaenobufs: i32 = 10055;
const win_wsaetimedout: i32 = 10060;
const win_wsanotinitialised: i32 = 10093;
const win_wsatry_again: i32 = 11002;

const SocketHandle = poller.SocketHandle;
const Poller = poller.Poller;
const max_fds_cap = poller.max_fds_cap;
const invalid_socket = poller.invalid_socket;
const setNonBlocking = poller.setNonBlocking;
const acceptNonBlocking = poller.acceptNonBlocking;
const acceptPeerNonBlocking = poller.acceptPeerNonBlocking;
const acceptBlockingClientNonBlocking = poller.acceptBlockingClientNonBlocking;
const recvNonBlocking = poller.recvNonBlocking;
const sendNonBlocking = poller.sendNonBlocking;
const closeSocket = poller.closeSocket;
const decodeIpv4Sockaddr = poller.decodeIpv4Sockaddr;
const encodeSockaddrWindows = poller.encodeSockaddrWindows;
const decodeIpAddressSockaddr = poller.decodeIpAddressSockaddr;
const unwrapIpv4MappedIpAddress = poller.unwrapIpv4MappedIpAddress;
const classifyPosixAcceptError = poller.classifyPosixAcceptError;
const classifyPosixAcceptErrorWithSocketType = poller.classifyPosixAcceptErrorWithSocketType;
const classifyWindowsAcceptError = poller.classifyWindowsAcceptError;
const AcceptError = poller.AcceptError;
const AcceptOutcome = poller.AcceptOutcome;
const AcceptPeerOutcome = poller.AcceptPeerOutcome;
const ReadOutcome = poller.ReadOutcome;
const WriteOutcome = poller.WriteOutcome;

test "Poller detects live loopback TCP readiness and non-blocking recv/send" {
    const os_driver = @import("os_driver.zig");
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var cli = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);

    var p = Poller(4){};
    try std.testing.expect(p.add(listener.handle(), 0, true, false));
    try std.testing.expect(p.wait(1000) >= 1);
    const e0 = p.entry(0);
    try std.testing.expect(e0.readable);
    try std.testing.expect(!e0.err);

    var srv = try listener.accept(io);
    defer srv.close(io);
    try std.testing.expect(setNonBlocking(srv.handle()));

    try cli.writeAll(io, "poller-ok");

    var rx: [32]u8 = undefined;
    var total_rx: usize = 0;
    for (0..8) |_| {
        p.clear();
        try std.testing.expect(p.add(srv.handle(), 42, true, false));
        try std.testing.expect(p.wait(1000) >= 1);
        const e1 = p.entry(0);
        try std.testing.expectEqual(@as(usize, 42), e1.token);
        try std.testing.expect(e1.readable);
        switch (recvNonBlocking(srv.handle(), rx[total_rx..])) {
            .bytes => |n| {
                total_rx += n;
                if (total_rx >= "poller-ok".len) break;
            },
            .would_block => continue,
            else => return error.UnexpectedRecvOutcome,
        }
    }
    try std.testing.expectEqualStrings("poller-ok", rx[0..total_rx]);
}

fn writeNativeTestFamily(storage: *[128]u8, total_len: u8, family: u16) void {
    if (comptime has_bsd_sockaddr_len) {
        storage[0] = total_len;
        storage[1] = @intCast(family);
    } else {
        std.mem.writeInt(u16, storage[0..2], family, native_endian);
    }
}

test "decodeIpv4Sockaddr maps AF_INET6 loopback, v4-mapped, and rejects remote IPv6 as 0.0.0.0" {
    var storage: [128]u8 align(8) = @splat(0);
    // 1. AF_INET6 ::1 (loopback) -> 127.0.0.1:8443
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u16, storage[2..4], 8443, .big);
    storage[23] = 1;
    const lo = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, lo.ip_v4);
    try std.testing.expectEqual(@as(u16, 8443), lo.port);

    // 2. AF_INET6 ::ffff:203.0.113.9 (v4-mapped) -> 203.0.113.9
    storage = @splat(0);
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u16, storage[2..4], 9000, .big);
    storage[18] = 0xff;
    storage[19] = 0xff;
    storage[20] = 203;
    storage[21] = 0;
    storage[22] = 113;
    storage[23] = 9;
    const mapped = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 203, 0, 113, 9 }, mapped.ip_v4);

    // 3. Remote IPv6 2001:db8::1 -> 0.0.0.0 (never 127.0.0.1)
    storage = @splat(0);
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u16, storage[2..4], 9001, .big);
    storage[8] = 0x20;
    storage[9] = 0x01;
    storage[23] = 1;
    const remote6 = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, remote6.ip_v4);
}

test "encodeSockaddrWindows, decodeIpAddressSockaddr, and unwrapIpv4MappedIpAddress validate layouts" {
    var storage: [128]u8 align(8) = undefined;

    const v4_in = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 8080 } };
    const v4_len = encodeSockaddrWindows(v4_in, &storage);
    try std.testing.expectEqual(@as(i32, 16), v4_len);
    try std.testing.expectEqual(@as(u16, @intCast(win_af_inet)), std.mem.readInt(u16, storage[0..2], .little));
    try std.testing.expectEqual(@as(u16, 8080), std.mem.readInt(u16, storage[2..4], .big));
    writeNativeTestFamily(&storage, 16, native_af_inet);
    const v4_out = decodeIpAddressSockaddr(&storage, @intCast(v4_len)) orelse return error.DecodeFailed;
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, v4_out.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 8080), v4_out.ip4.port);

    // Truncated IPv4 (< 16 bytes) and bogus family 512 (0x0200) must be rejected.
    try std.testing.expect(decodeIpAddressSockaddr(&storage, 8) == null);
    writeNativeTestFamily(&storage, 16, 255);
    if (comptime !has_bsd_sockaddr_len) {
        std.mem.writeInt(u16, storage[0..2], 512, native_endian);
    }
    try std.testing.expect(decodeIpAddressSockaddr(&storage, 16) == null);

    const v6_in = std.Io.net.IpAddress{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 9443,
        .flow = 0x01020304,
        .interface = .{ .index = 3 },
    } };
    const v6_len = encodeSockaddrWindows(v6_in, &storage);
    try std.testing.expectEqual(@as(i32, 28), v6_len);
    try std.testing.expectEqual(@as(u16, @intCast(win_af_inet6)), std.mem.readInt(u16, storage[0..2], .little));
    try std.testing.expectEqual(@as(u32, 0x01020304), std.mem.readInt(u32, storage[4..8], native_endian));
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, storage[24..28], .little));
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u32, storage[24..28], 3, native_endian);
    const v6_out = decodeIpAddressSockaddr(&storage, @intCast(v6_len)) orelse return error.DecodeFailed;
    try std.testing.expectEqual(v6_in.ip6.bytes, v6_out.ip6.bytes);
    try std.testing.expectEqual(@as(u16, 9443), v6_out.ip6.port);
    try std.testing.expectEqual(@as(u32, 0x01020304), v6_out.ip6.flow);
    try std.testing.expectEqual(@as(u32, 3), v6_out.ip6.interface.index);

    if (comptime !is_windows) {
        var native_in6: std.posix.sockaddr.in6 = std.mem.zeroes(std.posix.sockaddr.in6);
        native_in6.family = std.posix.AF.INET6;
        native_in6.port = std.mem.nativeToBig(u16, 9443);
        native_in6.flowinfo = 0x12345678;
        native_in6.addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        native_in6.scope_id = 3;
        storage = @splat(0);
        @memcpy(storage[0..@sizeOf(std.posix.sockaddr.in6)], std.mem.asBytes(&native_in6));
        const native_v6 = decodeIpAddressSockaddr(&storage, @sizeOf(std.posix.sockaddr.in6)) orelse return error.DecodeFailed;
        try std.testing.expectEqual(@as(u16, 9443), native_v6.ip6.port);
        try std.testing.expectEqual(@as(u32, 0x12345678), native_v6.ip6.flow);
        try std.testing.expectEqual(@as(u32, 3), native_v6.ip6.interface.index);
    }

    // Foreign-OS AF_INET6 values must be rejected on the current target.
    const foreign_af6: u16 = if (native_af_inet6 == 10) 28 else 10;
    writeNativeTestFamily(&storage, 28, foreign_af6);
    try std.testing.expect(decodeIpAddressSockaddr(&storage, 28) == null);

    // IPv4-mapped IPv6 unwraps to IPv4 while pure IPv6 remains IPv6.
    const mapped_v6 = std.Io.net.IpAddress{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 42 },
        .port = 443,
    } };
    const unwrapped = unwrapIpv4MappedIpAddress(mapped_v6);
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 42 }, unwrapped.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 443), unwrapped.ip4.port);
    try std.testing.expect(unwrapIpv4MappedIpAddress(v6_in) == .ip6);
}

test "classifyPosixAcceptError and classifyWindowsAcceptError distinguish transient, resource, and fatal listener errors" {
    const SyntheticPosixErrno = enum {
        SUCCESS,
        AGAIN,
        WOULDBLOCK,
        INTR,
        CONNABORTED,
        PROTO,
        PERM,
        TIMEDOUT,
        NETDOWN,
        NOPROTOOPT,
        HOSTDOWN,
        NONET,
        HOSTUNREACH,
        NETUNREACH,
        MFILE,
        NFILE,
        NOBUFS,
        NOMEM,
        NOSR,
        BADF,
        INVAL,
        NOTSOCK,
        OPNOTSUPP,
        FAULT,
        ACCES,
    };

    const transient_posix = [_]SyntheticPosixErrno{
        .SUCCESS,
        .AGAIN,
        .WOULDBLOCK,
        .INTR,
        .CONNABORTED,
        .PROTO,
        .TIMEDOUT,
        .NETDOWN,
        .NOPROTOOPT,
        .HOSTDOWN,
        .NONET,
        .HOSTUNREACH,
        .NETUNREACH,
    };
    for (transient_posix) |e| {
        try std.testing.expect(classifyPosixAcceptError(e) == null);
    }

    const recoverable_posix = [_]SyntheticPosixErrno{
        .MFILE,
        .NFILE,
        .NOBUFS,
        .NOMEM,
        .NOSR,
        .PERM,
    };
    for (recoverable_posix) |e| {
        const kind = classifyPosixAcceptError(e) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.resource_exhausted, kind);
        try std.testing.expect(kind.isRecoverable());
        const out = AcceptOutcome{ .err = kind };
        try std.testing.expect(out.isRecoverableError());
        try std.testing.expect(!out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), out.errorKind());
    }

    try std.testing.expect(classifyPosixAcceptErrorWithSocketType(SyntheticPosixErrno.OPNOTSUPP, true) == null);
    try std.testing.expectEqual(
        @as(?AcceptError, .listener_invalid),
        classifyPosixAcceptErrorWithSocketType(SyntheticPosixErrno.OPNOTSUPP, false),
    );

    const fatal_posix = [_]SyntheticPosixErrno{
        .BADF,
        .INVAL,
        .NOTSOCK,
        .FAULT,
        .ACCES,
    };
    for (fatal_posix) |e| {
        const kind = classifyPosixAcceptError(e) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.listener_invalid, kind);
        try std.testing.expect(!kind.isRecoverable());
        const out = AcceptOutcome{ .err = kind };
        try std.testing.expect(!out.isRecoverableError());
        try std.testing.expect(out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), out.errorKind());
    }

    if (comptime !is_windows) {
        try std.testing.expect(classifyPosixAcceptError(std.posix.E.AGAIN) == null);
        try std.testing.expect(classifyPosixAcceptError(std.posix.E.INTR) == null);
        try std.testing.expect(classifyPosixAcceptError(std.posix.E.CONNABORTED) == null);
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.MFILE));
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.NFILE));
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.NOBUFS));
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.NOMEM));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.BADF));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.INVAL));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.NOTSOCK));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.OPNOTSUPP));
    }

    // Windows Winsock2 error table verification (runs on all targets).
    const transient_win = [_]i32{
        0,
        win_wsaewouldblock,
        win_wsaeconnreset,
        win_wsaeintr,
        win_wsaeinprogress,
        win_wsaetimedout,
    };
    for (transient_win) |werr| {
        try std.testing.expect(classifyWindowsAcceptError(werr) == null);
    }

    const recoverable_win = [_]i32{
        win_wsaemfile,
        win_wsaenobufs,
        win_wsatry_again,
    };
    for (recoverable_win) |werr| {
        const kind = classifyWindowsAcceptError(werr) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.resource_exhausted, kind);
        try std.testing.expect(kind.isRecoverable());
        const peer_out = AcceptPeerOutcome{ .err = kind };
        try std.testing.expect(peer_out.isRecoverableError());
        try std.testing.expect(!peer_out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), peer_out.errorKind());
    }

    const fatal_win = [_]i32{
        win_wsaebadf,
        win_wsaefault,
        win_wsaeinval,
        win_wsaenotsock,
        win_wsaeopnotsupp,
        win_wsaenetdown,
        win_wsanotinitialised,
    };
    for (fatal_win) |werr| {
        const kind = classifyWindowsAcceptError(werr) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.listener_invalid, kind);
        try std.testing.expect(!kind.isRecoverable());
        const peer_out = AcceptPeerOutcome{ .err = kind };
        try std.testing.expect(!peer_out.isRecoverableError());
        try std.testing.expect(peer_out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), peer_out.errorKind());
    }
}

test "acceptNonBlocking reports listener_invalid on invalid, non-listening, and non-stream sockets" {
    const inv_out = acceptNonBlocking(invalid_socket);
    try std.testing.expect(inv_out.isFatalListenerError());
    try std.testing.expect(!inv_out.isRecoverableError());
    try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), inv_out.errorKind());

    const inv_peer_out = acceptPeerNonBlocking(invalid_socket);
    try std.testing.expect(inv_peer_out.isFatalListenerError());
    try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), inv_peer_out.errorKind());

    const inv_blk_out = acceptBlockingClientNonBlocking(invalid_socket);
    try std.testing.expect(inv_blk_out.isFatalListenerError());
    try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), inv_blk_out.errorKind());

    if (comptime !is_windows) {
        // Unbound / non-listening TCP socket returns EINVAL -> .listener_invalid.
        const raw_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
        if (std.posix.errno(raw_rc) == .SUCCESS) {
            const non_listening_fd: SocketHandle = @intCast(raw_rc);
            defer closeSocket(non_listening_fd);
            const nl_out = acceptNonBlocking(non_listening_fd);
            try std.testing.expect(nl_out.isFatalListenerError());
            try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), nl_out.errorKind());
        }
        // Non-stream UDP socket returns EOPNOTSUPP with SO_TYPE != SOCK_STREAM -> .listener_invalid.
        const udp_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
        if (std.posix.errno(udp_rc) == .SUCCESS) {
            const udp_fd: SocketHandle = @intCast(udp_rc);
            defer closeSocket(udp_fd);
            const udp_out = acceptNonBlocking(udp_fd);
            try std.testing.expect(udp_out.isFatalListenerError());
            try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), udp_out.errorKind());
        }
    }
}

test "Poller supports >1024 descriptors up to max_fds_cap" {
    try std.testing.expect(max_fds_cap >= 1025);
    var p = Poller(1025){};
    try std.testing.expectEqual(@as(usize, 0), p.len);
    p.clear();
    try std.testing.expectEqual(@as(usize, 0), p.wait(0));
}
