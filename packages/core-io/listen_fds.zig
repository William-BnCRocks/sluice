//! systemd socket activation (`LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES`)
//! parser and POSIX socket-handover classification helpers.
//!
//! Enables non-root `:80`/`:443` binding, multi-listener adoption (`https`,
//! `http`, `admin`, `quic`), and zero-downtime old-drains / new-accepts
//! restarts without dropping traffic.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const sd_listen_fds_start: i32 = 3;
pub const listen_fds_max: u32 = 64;

pub const ActivationRange = struct {
    first_fd: i32,
    count: u32,

    pub fn fdAt(self: ActivationRange, index: u32) i32 {
        assert(index < self.count);
        return self.first_fd + @as(i32, @intCast(index));
    }
};

pub const FdRole = enum {
    https,
    http,
    admin,
    quic,
    unknown,
};

pub const SocketKind = enum {
    tcp_inet,
    tcp_inet6,
    udp_inet,
    udp_inet6,
    unix_stream,
    unknown,

    pub fn isTcp(self: SocketKind) bool {
        return self == .tcp_inet or self == .tcp_inet6;
    }

    pub fn isUdp(self: SocketKind) bool {
        return self == .udp_inet or self == .udp_inet6;
    }
};

pub const NamedFd = struct {
    fd: i32,
    name: []const u8 = "",
    role: FdRole = .unknown,
};

pub const ActivationError = error{
    InvalidPid,
    InvalidCount,
    TooManyFds,
    InvalidFdNames,
    InvalidFd,
};

/// Maps a systemd `LISTEN_FDNAMES` token to a logical listener role.
pub fn classifyRole(name: []const u8) FdRole {
    if (name.len == 0) return .unknown;
    if (std.ascii.eqlIgnoreCase(name, "https") or
        std.ascii.eqlIgnoreCase(name, "tls") or
        std.ascii.eqlIgnoreCase(name, "public") or
        std.ascii.eqlIgnoreCase(name, "sluice-https") or
        std.ascii.eqlIgnoreCase(name, "sluice-tls"))
    {
        return .https;
    }
    if (std.ascii.eqlIgnoreCase(name, "http") or
        std.ascii.eqlIgnoreCase(name, "companion") or
        std.ascii.eqlIgnoreCase(name, "redirect") or
        std.ascii.eqlIgnoreCase(name, "sluice-http"))
    {
        return .http;
    }
    if (std.ascii.eqlIgnoreCase(name, "admin") or
        std.ascii.eqlIgnoreCase(name, "control") or
        std.ascii.eqlIgnoreCase(name, "sluice-admin"))
    {
        return .admin;
    }
    if (std.ascii.eqlIgnoreCase(name, "quic") or
        std.ascii.eqlIgnoreCase(name, "h3") or
        std.ascii.eqlIgnoreCase(name, "udp") or
        std.ascii.eqlIgnoreCase(name, "sluice-quic") or
        std.ascii.eqlIgnoreCase(name, "sluice-h3"))
    {
        return .quic;
    }
    return .unknown;
}

/// Fixed-capacity set of inherited listening descriptors with adoption tracking
/// so each descriptor is adopted at most once and unused descriptors can be
/// closed cleanly at startup.
pub const ActivationSet = struct {
    entries: [listen_fds_max]NamedFd = @splat(.{ .fd = -1 }),
    count: u32 = 0,
    adopted_mask: u64 = 0,
    has_names: bool = false,

    pub fn fromSlice(items: []const NamedFd) ActivationError!ActivationSet {
        if (items.len > listen_fds_max) return error.TooManyFds;
        var set = ActivationSet{};
        for (items, 0..) |item, i| {
            if (item.fd < 0) return error.InvalidFd;
            const role = if (item.role != .unknown) item.role else classifyRole(item.name);
            set.entries[i] = .{
                .fd = item.fd,
                .name = item.name,
                .role = role,
            };
            if (item.name.len > 0) set.has_names = true;
        }
        set.count = @intCast(items.len);
        try set.validateUniqueFds();
        return set;
    }

    pub fn validateUniqueFds(self: *const ActivationSet) ActivationError!void {
        if (self.count > listen_fds_max) return error.TooManyFds;
        const n: usize = @intCast(self.count);
        for (0..n) |i| {
            const fd = self.entries[i].fd;
            if (fd < 0) return error.InvalidFd;
            for (i + 1..n) |j| {
                if (self.entries[j].fd == fd) return error.InvalidFd;
            }
        }
    }

    fn validCount(self: *const ActivationSet) u32 {
        return @min(self.count, listen_fds_max);
    }

    pub fn slice(self: *const ActivationSet) []const NamedFd {
        return self.entries[0..self.validCount()];
    }

    pub fn isAdopted(self: *const ActivationSet, index: u32) bool {
        if (index >= self.validCount()) return false;
        return (self.adopted_mask & (@as(u64, 1) << @intCast(index))) != 0;
    }

    pub fn markAdopted(self: *ActivationSet, index: u32) void {
        if (index >= self.validCount()) return;
        self.adopted_mask |= @as(u64, 1) << @intCast(index);
    }

    /// Adopts the first unadopted descriptor with an exact case-insensitive name match.
    pub fn takeByName(self: *ActivationSet, name: []const u8) ?NamedFd {
        if (name.len == 0) return null;
        for (0..self.validCount()) |i| {
            const idx: u32 = @intCast(i);
            if (self.isAdopted(idx)) continue;
            if (std.ascii.eqlIgnoreCase(self.entries[i].name, name)) {
                self.markAdopted(idx);
                return self.entries[i];
            }
        }
        return null;
    }

    /// Adopts the first unadopted descriptor classified under `role`.
    pub fn takeByRole(self: *ActivationSet, role: FdRole) ?NamedFd {
        if (role == .unknown) return null;
        for (0..self.validCount()) |i| {
            const idx: u32 = @intCast(i);
            if (self.isAdopted(idx)) continue;
            if (self.entries[i].role == role) {
                self.markAdopted(idx);
                return self.entries[i];
            }
        }
        return null;
    }

    /// Adopts the descriptor at `index` if it is unnamed and not yet adopted.
    pub fn takeUnnamed(self: *ActivationSet, index: u32) ?NamedFd {
        if (index >= self.validCount()) return null;
        if (self.isAdopted(index)) return null;
        if (self.entries[index].name.len != 0) return null;
        self.markAdopted(index);
        return self.entries[index];
    }

    /// Adopts the first unadopted unnamed descriptor whose live POSIX socket type
    /// matches `want`. Used for backwards-compatible unnamed `LISTEN_FDS` sets
    /// (for example, one TCP socket plus one UDP/QUIC socket).
    pub fn takeUnnamedByTransport(self: *ActivationSet, want: enum { tcp, udp, unix }) ?NamedFd {
        for (0..self.validCount()) |i| {
            const idx: u32 = @intCast(i);
            if (self.isAdopted(idx)) continue;
            if (self.entries[i].name.len != 0) continue;
            const kind = classifySocketPosix(self.entries[i].fd);
            const matched = switch (want) {
                .tcp => kind.isTcp(),
                .udp => kind.isUdp(),
                .unix => kind == .unix_stream,
            };
            if (matched) {
                self.markAdopted(idx);
                return self.entries[i];
            }
        }
        return null;
    }

    /// Adopts the first unadopted descriptor whose classified role is `.unknown`
    /// (including unnamed descriptors and legacy systemd unit names) and whose
    /// live POSIX socket type matches `want`.
    pub fn takeUnknownByTransport(self: *ActivationSet, want: enum { tcp, udp, unix }) ?NamedFd {
        for (0..self.validCount()) |i| {
            const idx: u32 = @intCast(i);
            if (self.isAdopted(idx)) continue;
            if (self.entries[i].role != .unknown) continue;
            const kind = classifySocketPosix(self.entries[i].fd);
            const matched = switch (want) {
                .tcp => kind.isTcp(),
                .udp => kind.isUdp(),
                .unix => kind == .unix_stream,
            };
            if (matched) {
                self.markAdopted(idx);
                return self.entries[i];
            }
        }
        return null;
    }

    /// Closes every inherited descriptor that was not adopted, returning how many
    /// descriptors were closed. Safe no-op on Windows and freestanding targets.
    pub fn closeUnusedPosix(self: *ActivationSet) u32 {
        if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return 0;
        var closed: u32 = 0;
        for (0..self.validCount()) |i| {
            const idx: u32 = @intCast(i);
            if (self.isAdopted(idx)) continue;
            if (self.entries[i].fd >= 0) {
                _ = std.posix.system.close(self.entries[i].fd);
                self.entries[i].fd = -1;
                closed += 1;
            }
        }
        return closed;
    }
};

/// Pure parser for `LISTEN_PID` and `LISTEN_FDS` strings (testable without OS env mutation).
pub fn parseEnv(
    current_pid: i64,
    listen_pid_str: ?[]const u8,
    listen_fds_str: ?[]const u8,
) ActivationError!?ActivationRange {
    assert(current_pid > 0);
    const pid_raw = listen_pid_str orelse return null;
    const fds_raw = listen_fds_str orelse return null;

    const target_pid = std.fmt.parseInt(i64, pid_raw, 10) catch return error.InvalidPid;
    if (target_pid != current_pid) return null;

    const count = std.fmt.parseInt(u32, fds_raw, 10) catch return error.InvalidCount;
    if (count == 0) return null;
    if (count > listen_fds_max) return error.TooManyFds;

    return .{
        .first_fd = sd_listen_fds_start,
        .count = count,
    };
}

/// Pure parser for `LISTEN_PID`, `LISTEN_FDS`, and optional colon-separated
/// `LISTEN_FDNAMES` (`sd_listen_fds_with_names` convention).
///
/// If `listen_fdnames_str` contains fewer colon-separated names than `LISTEN_FDS`,
/// remaining descriptors receive an empty name (`""`, role `.unknown`). If it
/// contains more names than `LISTEN_FDS`, returns `error.InvalidFdNames`.
pub fn parseEnvWithNames(
    current_pid: i64,
    listen_pid_str: ?[]const u8,
    listen_fds_str: ?[]const u8,
    listen_fdnames_str: ?[]const u8,
) ActivationError!?ActivationSet {
    const range = (try parseEnv(current_pid, listen_pid_str, listen_fds_str)) orelse return null;
    var set = ActivationSet{
        .count = range.count,
    };
    for (0..range.count) |i| {
        set.entries[i] = .{
            .fd = range.fdAt(@intCast(i)),
            .name = "",
            .role = .unknown,
        };
    }

    if (listen_fdnames_str) |names_raw| {
        if (names_raw.len > 0) {
            var it = std.mem.splitScalar(u8, names_raw, ':');
            var idx: u32 = 0;
            while (it.next()) |name| : (idx += 1) {
                if (idx >= range.count) return error.InvalidFdNames;
                set.entries[idx].name = name;
                set.entries[idx].role = classifyRole(name);
                if (name.len > 0) set.has_names = true;
            }
        }
    }

    return set;
}

/// Sets `FD_CLOEXEC` on an inherited POSIX socket descriptor so child processes
/// (such as helper resolvers) never inherit listening sockets.
/// Duplicates an open POSIX descriptor (`dup(2)`), returning the new descriptor.
pub fn dupFdPosix(fd: i32) error{DupFailed}!i32 {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return error.DupFailed;
    const rc = std.posix.system.dup(fd);
    if (std.posix.errno(rc) != .SUCCESS) return error.DupFailed;
    return @intCast(rc);
}

/// Closes a POSIX descriptor if non-negative. Safe no-op on Windows/freestanding.
pub fn closeFdPosix(fd: i32) void {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return;
    if (fd >= 0) _ = std.posix.system.close(fd);
}

/// Returns `true` if `fd` refers to an open POSIX descriptor (`fcntl(F_GETFD)` succeeds).
pub fn isFdOpenPosix(fd: i32) bool {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return false;
    if (fd < 0) return false;
    return std.posix.errno(std.posix.system.fcntl(fd, std.posix.F.GETFD, @as(usize, 0))) == .SUCCESS;
}

pub fn setCloexecPosix(fd: i32) bool {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return true;
    if (fd < 0) return false;
    const flags_rc = std.posix.system.fcntl(fd, std.posix.F.GETFD, @as(usize, 0));
    if (std.posix.errno(flags_rc) != .SUCCESS) return false;
    const new_flags: usize = @as(usize, @intCast(flags_rc)) | @as(usize, std.posix.FD_CLOEXEC);
    return std.posix.errno(std.posix.system.fcntl(fd, std.posix.F.SETFD, new_flags)) == .SUCCESS;
}

/// Inspects a live POSIX socket descriptor's address family and socket type.
pub fn classifySocketPosix(fd: i32) SocketKind {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return .unknown;
    if (fd < 0) return .unknown;

    var sock_type: c_int = 0;
    var type_len: std.posix.socklen_t = @sizeOf(c_int);
    if (std.posix.errno(std.posix.system.getsockopt(
        fd,
        std.posix.SOL.SOCKET,
        std.posix.SO.TYPE,
        std.mem.asBytes(&sock_type).ptr,
        &type_len,
    )) != .SUCCESS) {
        return .unknown;
    }

    var sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var sa_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    if (std.posix.errno(std.posix.system.getsockname(fd, @ptrCast(&sa), &sa_len)) != .SUCCESS) {
        return .unknown;
    }

    if (sa.family == std.posix.AF.UNIX and sock_type == std.posix.SOCK.STREAM) {
        return .unix_stream;
    }
    if (sa.family == std.posix.AF.INET) {
        if (sock_type == std.posix.SOCK.STREAM) return .tcp_inet;
        if (sock_type == std.posix.SOCK.DGRAM) return .udp_inet;
    }
    if (sa.family == std.posix.AF.INET6) {
        if (sock_type == std.posix.SOCK.STREAM) return .tcp_inet6;
        if (sock_type == std.posix.SOCK.DGRAM) return .udp_inet6;
    }
    return .unknown;
}

/// Returns true iff `fd` is a socket in the listening state (`SO_ACCEPTCONN`).
pub fn isListeningSocketPosix(fd: i32) bool {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return false;
    if (fd < 0) return false;
    var listening: c_int = 0;
    var len: std.posix.socklen_t = @sizeOf(c_int);
    if (std.posix.errno(std.posix.system.getsockopt(
        fd,
        std.posix.SOL.SOCKET,
        std.posix.SO.ACCEPTCONN,
        std.mem.asBytes(&listening).ptr,
        &len,
    )) != .SUCCESS) {
        return false;
    }
    return listening != 0;
}

/// Returns true iff `fd` is an IPv4 (`127.0.0.0/8`) or IPv6 (`::1`) loopback socket.
pub fn isLoopbackSocketPosix(fd: i32) bool {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return false;
    if (fd < 0) return false;
    var sa: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var sa_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    if (std.posix.errno(std.posix.system.getsockname(fd, @ptrCast(&sa), &sa_len)) != .SUCCESS) {
        return false;
    }
    if (sa.family == std.posix.AF.INET) {
        const sin: *const std.posix.sockaddr.in = @ptrCast(@alignCast(&sa));
        const ip_bytes: [4]u8 = @bitCast(sin.addr);
        return ip_bytes[0] == 127;
    }
    if (sa.family == std.posix.AF.INET6) {
        const sin6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(&sa));
        const loopback_v6 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        return std.mem.eql(u8, &sin6.addr, &loopback_v6);
    }
    return false;
}

/// Queries the bound local port of an inherited IPv4/IPv6 socket descriptor.
pub fn queryBoundPortPosix(fd: i32, fallback_port: u16) u16 {
    return (queryBoundIpPosix(fd) orelse return fallback_port).getPort();
}

pub fn queryBoundIpPosix(fd: i32) ?std.Io.net.IpAddress {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return null;
    if (fd < 0) return null;
    var sa: [128]u8 align(@alignOf(std.posix.sockaddr.storage)) = undefined;
    var sa_len: std.posix.socklen_t = sa.len;
    if (std.posix.errno(std.posix.system.getsockname(fd, @ptrCast(&sa), &sa_len)) != .SUCCESS) return null;
    return @import("poller.zig").decodeIpAddressSockaddr(&sa, sa_len);
}

/// Returns true iff `fd` is a non-abstract, filesystem-bound `AF_UNIX` socket
/// owned by the current effective UID with exact `0600` (owner-only) permissions.
pub fn isOwnerOnlyUnixSocketPosix(fd: i32) bool {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return false;
    if (fd < 0) return false;
    var sun: std.posix.sockaddr.un = std.mem.zeroes(std.posix.sockaddr.un);
    var sun_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.un);
    if (std.posix.errno(std.posix.system.getsockname(fd, @ptrCast(&sun), &sun_len)) != .SUCCESS) {
        return false;
    }
    if (sun.family != std.posix.AF.UNIX) return false;
    const path_offset = @offsetOf(std.posix.sockaddr.un, "path");
    if (sun_len <= path_offset) return false;
    const max_len = @min(@as(usize, @intCast(sun_len)) - path_offset, sun.path.len);
    if (max_len == 0 or sun.path[0] == 0) return false;

    var path_len: usize = 0;
    while (path_len < max_len and sun.path[path_len] != 0) : (path_len += 1) {}
    if (path_len == 0) return false;

    var path_buf: [sun.path.len + 1]u8 = @splat(0);
    @memcpy(path_buf[0..path_len], sun.path[0..path_len]);
    const path_z: [*:0]const u8 = @ptrCast(&path_buf);

    if (comptime builtin.os.tag == .linux) {
        var stx: std.os.linux.Statx = std.mem.zeroes(std.os.linux.Statx);
        const mask = std.os.linux.STATX{ .TYPE = true, .MODE = true, .UID = true };
        if (std.posix.errno(std.os.linux.statx(
            std.os.linux.AT.FDCWD,
            path_z,
            std.os.linux.AT.SYMLINK_NOFOLLOW,
            mask,
            &stx,
        )) != .SUCCESS) {
            return false;
        }
        if ((stx.mode & std.posix.S.IFMT) != std.posix.S.IFSOCK) return false;
        if ((stx.mode & 0o777) != 0o600) return false;
        if (stx.uid != std.posix.system.geteuid()) return false;
    } else {
        var st: std.posix.Stat = undefined;
        if (std.posix.errno(std.posix.system.fstatat(
            std.posix.AT.FDCWD,
            path_z,
            &st,
            std.posix.AT.SYMLINK_NOFOLLOW,
        )) != .SUCCESS) {
            return false;
        }
        if ((st.mode & std.posix.S.IFMT) != std.posix.S.IFSOCK) return false;
        if ((st.mode & 0o777) != 0o600) return false;
        if (st.uid != std.posix.system.geteuid()) return false;
    }
    return true;
}

test "LISTEN_FDS parses matching PID, ignores mismatched PID, and enforces cap" {
    const ok = (try parseEnv(1234, "1234", "3")) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 3), ok.first_fd);
    try std.testing.expectEqual(@as(u32, 3), ok.count);
    try std.testing.expectEqual(@as(i32, 5), ok.fdAt(2));

    try std.testing.expect((try parseEnv(1234, "9999", "2")) == null);
    try std.testing.expect((try parseEnv(1234, null, "2")) == null);
    try std.testing.expectError(error.TooManyFds, parseEnv(1234, "1234", "99"));
}

test "LISTEN_FDNAMES parses roles, prevents double adoption, and rejects excess names" {
    var set = (try parseEnvWithNames(42, "42", "4", "https:http:admin:quic")) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 4), set.count);
    try std.testing.expect(set.has_names);

    const https_fd = set.takeByRole(.https) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 3), https_fd.fd);
    try std.testing.expectEqualStrings("https", https_fd.name);
    // Second adoption for the same role returns null.
    try std.testing.expect(set.takeByRole(.https) == null);

    const http_fd = set.takeByRole(.http) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 4), http_fd.fd);

    const admin_fd = set.takeByRole(.admin) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 5), admin_fd.fd);

    const quic_fd = set.takeByRole(.quic) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 6), quic_fd.fd);

    // Fewer names than LISTEN_FDS leaves trailing entries unnamed.
    var partial = (try parseEnvWithNames(42, "42", "2", "tls")) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(FdRole.https, partial.slice()[0].role);
    try std.testing.expectEqual(FdRole.unknown, partial.slice()[1].role);
    try std.testing.expectEqualStrings("", partial.slice()[1].name);
    const unnamed = partial.takeUnnamed(1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 4), unnamed.fd);

    // More names than LISTEN_FDS fails closed.
    try std.testing.expectError(
        error.InvalidFdNames,
        parseEnvWithNames(42, "42", "2", "https:http:admin"),
    );
}

test "POSIX socket classification, loopback verification, cloexec, and unused fd cleanup" {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return;

    const tcp_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(tcp_rc));
    const tcp_fd: i32 = @intCast(tcp_rc);
    errdefer _ = std.posix.system.close(tcp_fd);

    var sin = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
    };
    try std.testing.expectEqual(
        std.posix.E.SUCCESS,
        std.posix.errno(std.posix.system.bind(tcp_fd, @ptrCast(&sin), @sizeOf(std.posix.sockaddr.in))),
    );
    try std.testing.expectEqual(SocketKind.tcp_inet, classifySocketPosix(tcp_fd));
    try std.testing.expect(!isListeningSocketPosix(tcp_fd));
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.listen(tcp_fd, 1)));
    try std.testing.expect(isListeningSocketPosix(tcp_fd));
    try std.testing.expect(!isListeningSocketPosix(-1));
    try std.testing.expect(isLoopbackSocketPosix(tcp_fd));
    try std.testing.expect(queryBoundPortPosix(tcp_fd, 0) > 0);
    try std.testing.expect(setCloexecPosix(tcp_fd));

    const udp_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(udp_rc));
    const udp_fd: i32 = @intCast(udp_rc);
    errdefer _ = std.posix.system.close(udp_fd);
    try std.testing.expectEqual(
        std.posix.E.SUCCESS,
        std.posix.errno(std.posix.system.bind(udp_fd, @ptrCast(&sin), @sizeOf(std.posix.sockaddr.in))),
    );
    try std.testing.expectEqual(SocketKind.udp_inet, classifySocketPosix(udp_fd));

    var set = try ActivationSet.fromSlice(&.{
        .{ .fd = tcp_fd, .name = "https" },
        .{ .fd = udp_fd, .name = "unused" },
    });
    const adopted = set.takeByRole(.https) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(tcp_fd, adopted.fd);

    // Only the unadopted UDP fd is closed by closeUnusedPosix.
    const closed_count = set.closeUnusedPosix();
    try std.testing.expectEqual(@as(u32, 1), closed_count);
    // Adopted TCP fd remains valid until explicitly closed.
    try std.testing.expectEqual(SocketKind.tcp_inet, classifySocketPosix(tcp_fd));
    _ = std.posix.system.close(tcp_fd);
}

test "ActivationSet enforces runtime bounds even with out-of-range count or index" {
    var set = ActivationSet{ .count = listen_fds_max + 17 };
    try std.testing.expectEqual(@as(usize, listen_fds_max), set.slice().len);
    try std.testing.expect(!set.isAdopted(listen_fds_max));
    try std.testing.expect(!set.isAdopted(listen_fds_max + 5));
    // Must not trap or invoke UB in any build mode.
    set.markAdopted(listen_fds_max);
    set.markAdopted(listen_fds_max + 5);
    try std.testing.expectEqual(@as(u64, 0), set.adopted_mask);
}

test "isOwnerOnlyUnixSocketPosix distinguishes 0600 and 0666 Unix sockets" {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return;

    const path_0600 = "/tmp/sluice-listen-fds-0600.sock";
    const path_0666 = "/tmp/sluice-listen-fds-0666.sock";
    _ = std.posix.system.unlink(path_0600);
    _ = std.posix.system.unlink(path_0666);
    defer _ = std.posix.system.unlink(path_0600);
    defer _ = std.posix.system.unlink(path_0666);

    const bindUnixAt = struct {
        fn call(path: []const u8, mode: std.posix.mode_t) !i32 {
            const rc = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
            try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(rc));
            const fd: i32 = @intCast(rc);
            errdefer _ = std.posix.system.close(fd);
            var sun: std.posix.sockaddr.un = std.mem.zeroes(std.posix.sockaddr.un);
            sun.family = std.posix.AF.UNIX;
            @memcpy(sun.path[0..path.len], path);
            const addr_len: std.posix.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + path.len + 1);
            try std.testing.expectEqual(
                std.posix.E.SUCCESS,
                std.posix.errno(std.posix.system.bind(fd, @ptrCast(&sun), addr_len)),
            );
            var pz: [108]u8 = @splat(0);
            @memcpy(pz[0..path.len], path);
            try std.testing.expectEqual(
                std.posix.E.SUCCESS,
                std.posix.errno(std.posix.system.chmod(@ptrCast(&pz), mode)),
            );
            return fd;
        }
    }.call;

    const fd_0600 = try bindUnixAt(path_0600, 0o600);
    defer _ = std.posix.system.close(fd_0600);
    try std.testing.expect(isOwnerOnlyUnixSocketPosix(fd_0600));

    const fd_0666 = try bindUnixAt(path_0666, 0o666);
    defer _ = std.posix.system.close(fd_0666);
    try std.testing.expect(!isOwnerOnlyUnixSocketPosix(fd_0666));
}
