//! Portable POSIX `AF_UNIX` `SOCK_STREAM` non-blocking listener and client
//! connector sealed inside `core-io` (zero dynamic allocation, `chmod 0600`).

const std = @import("std");
const builtin = @import("builtin");
const poller = @import("poller.zig");

pub const max_path_bytes: usize = 104;

pub const UnixListener = struct {
    fd: poller.SocketHandle = poller.invalid_socket,
    path_buf: [108]u8 = @splat(0),
    path_len: usize = 0,
    bound_inode: std.Io.File.INode = 0,
    has_bound_inode: bool = false,

    /// Binds a non-blocking `AF_UNIX` `SOCK_STREAM` listener at `path`, sets
    /// `FD_CLOEXEC`, restricts socket permissions to `0600` before `listen`,
    /// records the bound socket's inode identity, and unlinks only stale
    /// (dead, `ECONNREFUSED`) sockets at `path`. Returns `error.AddressInUse`
    /// if a live listener is already bound or if `path` is not a socket, and
    /// `error.UnixSocketUnsupported` on Windows.
    pub fn bind(io: std.Io, path: []const u8, backlog: u31) !UnixListener {
        if (comptime builtin.os.tag == .windows) return error.UnixSocketUnsupported;
        if (path.len == 0) return error.InvalidUnixSocketPath;
        const max_sun = @sizeOf(@FieldType(std.posix.sockaddr.un, "path")) - 1;
        if (path.len > max_sun or path.len > max_path_bytes) return error.UnixSocketPathTooLong;
        if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidUnixSocketPath;

        var self = UnixListener{ .path_len = path.len };
        @memcpy(self.path_buf[0..path.len], path);
        self.path_buf[path.len] = 0;
        const path_z: [*:0]const u8 = @ptrCast(&self.path_buf);

        var sun: std.posix.sockaddr.un = std.mem.zeroes(std.posix.sockaddr.un);
        sun.family = std.posix.AF.UNIX;
        @memcpy(sun.path[0..path.len], path);
        const addr_len: std.posix.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + path.len + 1);

        // Only unlink a pre-existing path if stat confirms it is a stale socket
        // (probing with a non-blocking connect returns ECONNREFUSED).
        if (std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false })) |st| {
            if (st.kind != .unix_domain_socket) {
                return error.AddressInUse;
            }
            const probe_rc = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
            if (std.posix.errno(probe_rc) != .SUCCESS) return error.SocketCreateFailed;
            const probe_fd: poller.SocketHandle = @intCast(probe_rc);
            defer poller.closeSocket(probe_fd);
            _ = poller.setNonBlocking(probe_fd);
            const conn_rc = std.posix.system.connect(probe_fd, @ptrCast(&sun), addr_len);
            switch (std.posix.errno(conn_rc)) {
                .CONNREFUSED => {
                    _ = std.posix.system.unlink(path_z);
                },
                .NOENT => {},
                else => return error.AddressInUse,
            }
        } else |_| {}

        const sock_rc = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
        if (std.posix.errno(sock_rc) != .SUCCESS) return error.SocketCreateFailed;
        const fd: poller.SocketHandle = @intCast(sock_rc);
        errdefer poller.closeSocket(fd);

        if (!poller.setNonBlocking(fd)) return error.SocketConfigFailed;
        _ = std.posix.system.fcntl(fd, std.posix.F.SETFD, @as(usize, std.posix.FD_CLOEXEC));

        const bind_rc = std.posix.system.bind(fd, @ptrCast(&sun), addr_len);
        if (std.posix.errno(bind_rc) != .SUCCESS) return error.BindFailed;
        errdefer _ = std.posix.system.unlink(path_z);

        // Restrict socket file to owner read/write before listening.
        if (std.posix.errno(std.posix.system.chmod(path_z, 0o600)) != .SUCCESS) {
            return error.ChmodFailed;
        }
        if (std.posix.errno(std.posix.system.listen(fd, backlog)) != .SUCCESS) {
            return error.ListenFailed;
        }

        // Record the bound socket entry's inode so close() only unlinks our own entry.
        if (std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false })) |st| {
            if (st.kind == .unix_domain_socket) {
                self.bound_inode = st.inode;
                self.has_bound_inode = true;
            }
        } else |_| {}

        self.fd = fd;
        return self;
    }

    /// Adopts an already-bound `AF_UNIX` `SOCK_STREAM` listener descriptor
    /// (for example from systemd `LISTEN_FDS` / `LISTEN_FDNAMES`). Marks it
    /// non-blocking and `FD_CLOEXEC` and intentionally leaves `path_len = 0`
    /// so `close()` never unlinks a supervisor-managed socket path.
    pub fn fromInheritedFd(fd: poller.SocketHandle) !UnixListener {
        if (comptime builtin.os.tag == .windows) return error.UnixSocketUnsupported;
        if (!poller.isValid(fd)) return error.InvalidFd;
        if (!poller.setNonBlocking(fd)) return error.SocketConfigFailed;
        poller.setCloseOnExec(fd);
        return .{
            .fd = fd,
            .path_len = 0,
            .has_bound_inode = false,
        };
    }

    pub fn handle(self: *const UnixListener) poller.SocketHandle {
        return self.fd;
    }

    pub fn close(self: *UnixListener, io: std.Io) void {
        if (poller.isValid(self.fd)) {
            poller.closeSocket(self.fd);
            self.fd = poller.invalid_socket;
        }
        if (comptime builtin.os.tag != .windows) {
            if (self.path_len > 0) {
                if (self.has_bound_inode) {
                    const path = self.path_buf[0..self.path_len];
                    if (std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false })) |st| {
                        if (st.kind == .unix_domain_socket and st.inode == self.bound_inode) {
                            const path_z: [*:0]const u8 = @ptrCast(&self.path_buf);
                            _ = std.posix.system.unlink(path_z);
                        }
                    } else |_| {}
                }
                self.path_len = 0;
                self.has_bound_inode = false;
            }
        }
    }
};

/// Connects a blocking `AF_UNIX` `SOCK_STREAM` client socket to `path`.
pub fn connectBlocking(path: []const u8) !poller.SocketHandle {
    if (comptime builtin.os.tag == .windows) return error.UnixSocketUnsupported;
    if (path.len == 0) return error.InvalidUnixSocketPath;
    const max_sun = @sizeOf(@FieldType(std.posix.sockaddr.un, "path")) - 1;
    if (path.len > max_sun or path.len > max_path_bytes) return error.UnixSocketPathTooLong;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidUnixSocketPath;

    const sock_rc = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
    if (std.posix.errno(sock_rc) != .SUCCESS) return error.SocketCreateFailed;
    const fd: poller.SocketHandle = @intCast(sock_rc);
    errdefer poller.closeSocket(fd);

    var sun: std.posix.sockaddr.un = std.mem.zeroes(std.posix.sockaddr.un);
    sun.family = std.posix.AF.UNIX;
    @memcpy(sun.path[0..path.len], path);
    const addr_len: std.posix.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + path.len + 1);
    if (std.posix.errno(std.posix.system.connect(fd, @ptrCast(&sun), addr_len)) != .SUCCESS) {
        return error.ConnectFailed;
    }
    return fd;
}

test "UnixListener rejects live socket hijack, recovers stale socket, and preserves replacements on close" {
    if (comptime builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var rand_bytes: [8]u8 = undefined;
    io.random(&rand_bytes);
    var path_buf: [96]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&path_buf, "/tmp/sluice-unix-own-{x}.sock", .{&rand_bytes});

    // 1. Live socket at path must not be hijacked by a second bind.
    var listener_a = try UnixListener.bind(io, sock_path, 8);
    try std.testing.expectError(error.AddressInUse, UnixListener.bind(io, sock_path, 8));

    // 2. Simulate an uncleaned stale socket (fd closed without unlink): new bind recovers it.
    poller.closeSocket(listener_a.fd);
    listener_a.fd = poller.invalid_socket;

    var listener_b = try UnixListener.bind(io, sock_path, 8);
    defer listener_b.close(io);

    // 3. Closing A must not unlink B's replacement socket at the same pathname.
    listener_a.close(io);
    const st = try std.Io.Dir.cwd().statFile(io, sock_path, .{ .follow_symlinks = false });
    try std.testing.expectEqual(std.Io.File.Kind.unix_domain_socket, st.kind);
    try std.testing.expectEqual(listener_b.bound_inode, st.inode);
}
