//! os_driver: Cross-platform Zig 0.17 TCP & UDP socket driver wrapping
//! `IpAddress.listen` (POSIX) and Winsock2 (`ws2_32`, Windows) for TCP so
//! listener and stream handles interoperate seamlessly with `core_io.poller`,
//! `fromInheritedFd` (`LISTEN_FDS` socket activation), `TCP_NODELAY`, batched
//! UDP `sendMany`, and live kernel loopback tests. Zero heap allocation on the
//! hot path.
//!
//! Handle ownership on Windows:
//! - `core_io.poller.wsaEnsureInitialized()` pins a base process-lifetime
//!   `WSAStartup(2.2)` reference on first use so raw sockets returned by
//!   `acceptPeerNonBlocking` / `acceptNonBlocking` and listeners adopted via
//!   `fromInheritedFd` remain valid even after a `TcpListener` closes.
//! - `TcpListener.bind` / `bindIp` and `TcpStream.connect` / `connectIp` /
//!   `accept` / `acceptIfReady` each open a non-inheritable Winsock2 `SOCKET`
//!   and acquire a paired `wsaAcquire()` reference (`owns_wsa = true`).
//! - `close(io)` closes the socket via `closesocket` first and then releases
//!   its `wsaRelease()` reference, so listeners and accepted streams can be
//!   closed in any order and double-close is a safe no-op.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;
const assert = std.debug.assert;
const core_io = @import("root.zig");

const is_windows = builtin.os.tag == .windows;

fn setTcpNoDelay(fd: net.Socket.Handle) void {
    core_io.poller.setTcpNoDelay(fd);
}

pub fn toIpAddress(addr: core_io.Address) net.IpAddress {
    if (addr.ip_v6) |bytes| return .{ .ip6 = .{ .bytes = bytes, .port = addr.port, .interface = .{ .index = addr.scope_id } } };
    return .{ .ip4 = .{ .bytes = addr.ip_v4, .port = addr.port } };
}

pub fn fromIpAddress(ip: net.IpAddress) core_io.Address {
    return switch (ip) {
        .ip4 => |v4| .{ .ip_v4 = v4.bytes, .port = v4.port },
        // Keep IPv4-mapped sources in the socket's own family for UDP replies.
        .ip6 => |v6| .{ .ip_v4 = @splat(0), .ip_v6 = v6.bytes, .scope_id = v6.interface.index, .port = v6.port },
    };
}

var next_listener_generation: std.atomic.Value(u64) = .init(1);

fn allocListenerGeneration() u64 {
    return next_listener_generation.fetchAdd(1, .monotonic);
}

pub const TcpListener = struct {
    server: net.Server,
    bound_addr: core_io.Address,
    non_blocking: bool = false,
    owns_wsa: bool = false,
    winsock_backed: bool = false,
    generation: u64 = 0,

    pub const BindOptions = core_io.poller.WindowsBindOptions;

    /// Binds an IPv4 TCP listener. On Windows this opens a Winsock2 `SOCKET`
    /// with `SO_EXCLUSIVEADDRUSE` by default so `handle()` works directly with
    /// `core_io.poller`; on POSIX this delegates to `std.Io.net.IpAddress.listen`.
    pub fn bind(io: Io, addr: core_io.Address, backlog: u31) !TcpListener {
        return bindIp(io, toIpAddress(addr), backlog);
    }

    pub fn bindWithOptions(io: Io, addr: core_io.Address, backlog: u31, opts: BindOptions) !TcpListener {
        return bindIpWithOptions(io, toIpAddress(addr), backlog, opts);
    }

    /// Binds an IPv4 or IPv6 TCP listener.
    pub fn bindIp(io: Io, ip: net.IpAddress, backlog: u31) !TcpListener {
        return bindIpWithOptions(io, ip, backlog, .{});
    }

    /// Binds an IPv4 or IPv6 TCP listener with explicit `BindOptions`. Set
    /// `opts.exclusive_address_use = false` on Windows to bind with `SO_REUSEADDR`
    /// when a service needs immediate fixed-port restart while prior accepted
    /// connections are still open or draining in `TIME_WAIT`.
    pub fn bindIpWithOptions(io: Io, ip: net.IpAddress, backlog: u31, opts: BindOptions) !TcpListener {
        if (comptime is_windows) {
            const bound = try core_io.poller.windowsBindTcpListenerWithOptions(ip, backlog, opts);
            const Opts = @TypeOf(@as(net.Server, undefined).options);
            const default_opts: Opts = if (Opts == void) {} else .{ .mode = .stream, .protocol = .tcp };
            return .{
                .server = .{
                    .socket = .{
                        .handle = bound.handle,
                        .address = bound.bound_ip,
                    },
                    .options = default_opts,
                },
                .bound_addr = fromIpAddress(bound.bound_ip),
                .non_blocking = true,
                .owns_wsa = true,
                .winsock_backed = true,
                .generation = allocListenerGeneration(),
            };
        }
        const srv = try ip.listen(io, .{
            .kernel_backlog = backlog,
            .reuse_address = true,
        });
        return .{
            .server = srv,
            .bound_addr = fromIpAddress(srv.socket.address),
            .non_blocking = false,
            .owns_wsa = false,
            .generation = allocListenerGeneration(),
        };
    }

    /// Returns the full bound IPv4 or IPv6 address (including assigned ephemeral port).
    pub fn boundIp(self: *const TcpListener) net.IpAddress {
        return self.server.socket.address;
    }

    /// Adopts an already-bound listening socket FD (e.g. systemd `LISTEN_FDS`).
    pub fn fromInheritedFd(fd: net.Socket.Handle, addr: core_io.Address) TcpListener {
        var winsock_ok = false;
        if (comptime is_windows) {
            core_io.poller.wsaEnsureInitialized() catch {};
            winsock_ok = core_io.poller.setNonBlocking(fd);
        } else {
            core_io.poller.setCloseOnExec(fd);
        }
        const Opts = @TypeOf(@as(net.Server, undefined).options);
        const default_opts: Opts = if (Opts == void) {} else .{ .mode = .stream, .protocol = .tcp };
        return .{
            .server = .{
                .socket = .{
                    .handle = fd,
                    .address = toIpAddress(addr),
                },
                .options = default_opts,
            },
            .bound_addr = addr,
            .non_blocking = winsock_ok,
            .owns_wsa = false,
            .winsock_backed = winsock_ok,
            .generation = allocListenerGeneration(),
        };
    }

    pub fn setListenerNonBlocking(self: *TcpListener) bool {
        if (core_io.poller.setNonBlocking(self.handle())) {
            self.non_blocking = true;
            return true;
        }
        return false;
    }

    pub fn setListenerBlocking(self: *TcpListener) bool {
        if (comptime is_windows) {
            // Owned Windows listeners stay permanently non-blocking so WSAPoll-backed
            // accept calls remain cancellable.
            if (self.winsock_backed) {
                self.non_blocking = true;
            }
            return false;
        }
        if (core_io.poller.setBlocking(self.handle())) {
            self.non_blocking = false;
            return true;
        }
        return false;
    }

    pub fn accept(self: *TcpListener, io: Io) !TcpStream {
        if (comptime is_windows) {
            if (!self.winsock_backed) return error.AcceptFailed;
            const accepted = try core_io.poller.windowsAcceptTcpBlocking(
                self.handle(),
                io,
            );
            return .{
                .stream = .{
                    .socket = .{
                        .handle = accepted.handle,
                        .address = accepted.peer_ip,
                    },
                },
                .peer_addr = core_io.Address.fromPeer(accepted.peer_ip),
                .owns_wsa = true,
            };
        }
        const stream = try self.server.accept(io);
        setTcpNoDelay(stream.socket.handle);
        core_io.poller.setCloseOnExec(stream.socket.handle);
        return .{
            .stream = stream,
            .peer_addr = core_io.Address.fromPeer(stream.socket.address),
            .owns_wsa = false,
        };
    }

    pub const AcceptIfReadyError = error{
        SystemResources,
        AcceptFailed,
    };

    /// Non-blocking accept on the listener socket that returns a blocking `TcpStream`,
    /// or `null` on `EAGAIN`/`WSAEWOULDBLOCK` if a queued connection disappeared between
    /// `poll` readiness and `accept`.
    ///
    /// Returns `error.SystemResources` on temporary descriptor or kernel buffer
    /// exhaustion (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `WSAEMFILE`, `WSAENOBUFS`)
    /// when the listener remains valid and can be retried after a brief pause, and
    /// `error.AcceptFailed` when the listener handle itself is invalid or closed and
    /// must be reopened. Restores the listener's tracked blocking mode on exit.
    pub fn acceptIfReady(self: *TcpListener) AcceptIfReadyError!?TcpStream {
        defer if (self.non_blocking) {
            _ = core_io.poller.setNonBlocking(self.handle());
        };
        switch (core_io.poller.acceptBlockingClientNonBlocking(self.handle())) {
            .accepted => |peer| {
                if (comptime is_windows) {
                    core_io.poller.wsaAcquire() catch {
                        core_io.poller.closeSocket(peer.handle);
                        return error.SystemResources;
                    };
                }
                return .{
                    .stream = .{
                        .socket = .{
                            .handle = peer.handle,
                            .address = peer.peer_ip,
                        },
                    },
                    .peer_addr = core_io.Address.fromPeer(peer.peer_ip),
                    .owns_wsa = is_windows,
                };
            },
            .would_block => return null,
            .err => |kind| return switch (kind) {
                .resource_exhausted => error.SystemResources,
                .listener_invalid => error.AcceptFailed,
            },
        }
    }

    /// Polls the listener up to `poll_ms` for a queued connection or error event.
    pub fn waitReadable(self: *const TcpListener, poll_ms: i32) bool {
        var p = core_io.poller.Poller(1){};
        if (!p.add(self.handle(), 0, true, false)) return true;
        const ready = p.wait(poll_ms);
        if (ready <= 0) return false;
        const ev = p.entry(0);
        return ev.readable or ev.err;
    }

    pub fn handle(self: *const TcpListener) net.Socket.Handle {
        return self.server.socket.handle;
    }

    pub fn close(self: *TcpListener, io: Io) void {
        if (comptime is_windows) {
            if (self.winsock_backed) {
                if (core_io.poller.isValid(self.server.socket.handle)) {
                    core_io.poller.closeSocket(self.server.socket.handle);
                    self.server.socket.handle = core_io.poller.invalid_socket;
                }
                if (self.owns_wsa) {
                    self.owns_wsa = false;
                    core_io.poller.wsaRelease();
                }
                return;
            }
            self.server.deinit(io);
            return;
        }
        self.server.deinit(io);
    }
};

pub const TcpStream = struct {
    stream: net.Stream,
    peer_addr: core_io.Address,
    owns_wsa: bool = false,

    pub fn connect(io: Io, addr: core_io.Address) !TcpStream {
        return connectIp(io, toIpAddress(addr));
    }

    /// Connects a TCP stream to an IPv4 endpoint with an optional wall-clock
    /// deadline (`deadline_ns` on `std.Io.Clock.awake`) and cooperative `CancelToken`.
    pub fn connectBounded(
        io: Io,
        addr: core_io.Address,
        deadline_ns: ?i96,
        cancel: ?*const core_io.poller.CancelToken,
    ) !TcpStream {
        return connectIpBounded(io, toIpAddress(addr), deadline_ns, cancel);
    }

    /// Connects a TCP stream to an IPv4 or IPv6 endpoint.
    pub fn connectIp(io: Io, ip: net.IpAddress) !TcpStream {
        if (comptime is_windows) {
            const connected = try core_io.poller.windowsConnectTcp(io, ip);
            return .{
                .stream = .{
                    .socket = .{
                        .handle = connected.handle,
                        .address = connected.local_ip,
                    },
                },
                .peer_addr = core_io.Address.fromPeer(ip),
                .owns_wsa = true,
            };
        }
        const stream = try ip.connect(io, .{ .mode = .stream });
        setTcpNoDelay(stream.socket.handle);
        core_io.poller.setCloseOnExec(stream.socket.handle);
        return .{
            .stream = stream,
            .peer_addr = core_io.Address.fromPeer(ip),
            .owns_wsa = false,
        };
    }

    /// Connects a TCP stream to an IPv4 or IPv6 endpoint with an optional
    /// wall-clock deadline and cooperative `CancelToken` across Linux, macOS, and Windows.
    pub fn connectIpBounded(
        io: Io,
        ip: net.IpAddress,
        deadline_ns: ?i96,
        cancel: ?*const core_io.poller.CancelToken,
    ) !TcpStream {
        if (comptime is_windows) {
            const connected = try core_io.poller.windowsConnectTcpBounded(io, ip, deadline_ns, cancel);
            return .{
                .stream = .{
                    .socket = .{
                        .handle = connected.handle,
                        .address = connected.local_ip,
                    },
                },
                .peer_addr = core_io.Address.fromPeer(ip),
                .owns_wsa = true,
            };
        }
        const connected = try core_io.poller.posixConnectTcpBounded(io, ip, deadline_ns, cancel);
        return .{
            .stream = .{
                .socket = .{
                    .handle = connected.handle,
                    .address = connected.local_ip,
                },
            },
            .peer_addr = core_io.Address.fromPeer(ip),
            .owns_wsa = false,
        };
    }

    /// Applies OS socket `SO_RCVTIMEO` and `SO_SNDTIMEO` deadlines (POSIX `timeval`, Windows `DWORD` ms)
    /// to defeat slowloris and idle stalls.
    pub fn setTimeouts(self: *const TcpStream, recv_ms: u32, send_ms: u32) void {
        const fd = self.stream.socket.handle;
        if (comptime is_windows) {
            core_io.poller.setWindowsTimeouts(fd, recv_ms, send_ms);
            return;
        }
        if (recv_ms > 0) {
            const tv = std.posix.timeval{
                .sec = @intCast(recv_ms / 1000),
                .usec = @intCast((recv_ms % 1000) * 1000),
            };
            std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, &std.mem.toBytes(tv)) catch {};
        }
        if (send_ms > 0) {
            const tv = std.posix.timeval{
                .sec = @intCast(send_ms / 1000),
                .usec = @intCast((send_ms % 1000) * 1000),
            };
            std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, &std.mem.toBytes(tv)) catch {};
        }
    }

    pub fn setNonBlocking(self: *const TcpStream) bool {
        return core_io.poller.setNonBlocking(self.handle());
    }

    pub fn setBlocking(self: *const TcpStream) bool {
        return core_io.poller.setBlocking(self.handle());
    }

    pub fn isNonBlockingPosix(self: *const TcpStream) ?bool {
        if (comptime is_windows) return true;
        const flags = std.posix.system.fcntl(self.handle(), std.posix.F.GETFL, @as(usize, 0));
        if (std.posix.errno(flags) != .SUCCESS) return null;
        const cur: usize = if (@typeInfo(@TypeOf(flags)).int.signedness == .signed)
            @intCast(flags)
        else
            flags;
        const OInt = @typeInfo(std.posix.O).@"struct".backing_integer.?;
        const o_nonblock: usize = @intCast(@as(OInt, @bitCast(std.posix.O{ .NONBLOCK = true })));
        return (cur & o_nonblock) != 0;
    }

    pub fn hasPendingInput(self: *const TcpStream) bool {
        var poller = core_io.poller.Poller(1){};
        if (!poller.add(self.handle(), 0, true, false)) return false;
        return poller.wait(0) != 0;
    }

    pub fn recvNonBlocking(self: *const TcpStream, buf: []u8) core_io.poller.ReadOutcome {
        return core_io.poller.recvNonBlocking(self.handle(), buf);
    }

    pub fn sendNonBlocking(self: *const TcpStream, data: []const u8) core_io.poller.WriteOutcome {
        return core_io.poller.sendNonBlocking(self.handle(), data);
    }

    pub fn waitReady(
        self: *const TcpStream,
        io: Io,
        want_read: bool,
        want_write: bool,
        step_deadline_ns: ?i96,
        cancel: ?*const core_io.poller.CancelToken,
    ) error{ Canceled, ReadTimeout, SocketPollFailed }!void {
        var poller = core_io.poller.Poller(1){};
        if (!poller.add(self.handle(), 0, want_read, want_write)) return error.SocketPollFailed;
        while (true) {
            try core_io.poller.checkCanceled(io, cancel);
            const wait_ms: i32 = if (step_deadline_ns) |dl| blk: {
                const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
                if (now_ns >= dl) return error.ReadTimeout;
                const max_wait_ns: i96 = @as(i96, 25) * std.time.ns_per_ms;
                const rem_ns = @min(dl - now_ns, max_wait_ns);
                const rem_ms_i96 = @max(@as(i96, 1), @divTrunc(rem_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms));
                break :blk @intCast(rem_ms_i96);
            } else 25;
            const ready = poller.wait(wait_ms);
            if (ready > 0) return;
            if (step_deadline_ns) |dl| {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
            }
        }
    }

    pub fn handle(self: *const TcpStream) net.Socket.Handle {
        return self.stream.socket.handle;
    }

    /// Reads up to `buf.len` bytes from the socket, retrying `EINTR` and returning
    /// `error.WouldBlock` on `EAGAIN`/`SO_RCVTIMEO` expiry without panicking in Debug builds.
    pub fn read(self: *const TcpStream, io: Io, buf: []u8) !usize {
        if (buf.len == 0) return 0;
        if (comptime is_windows) {
            return core_io.poller.windowsRecvBlocking(self.stream.socket.handle, io, buf);
        } else {
            const fd = self.stream.socket.handle;
            while (true) {
                const rc = std.posix.system.read(fd, buf.ptr, buf.len);
                const n: isize = @bitCast(rc);
                if (n >= 0) return @intCast(n);
                const err = std.posix.errno(rc);
                if (err == .INTR) {
                    try io.checkCancel();
                    continue;
                }
                if (err == .AGAIN) return error.WouldBlock;
                return error.ReadFailed;
            }
        }
    }

    /// Writes all `data` bytes to the socket, retrying `EINTR` and returning
    /// `error.WouldBlock` on `EAGAIN`/`SO_SNDTIMEO` expiry without panicking in Debug builds.
    pub fn writeAll(self: *const TcpStream, io: Io, data: []const u8) !void {
        if (data.len == 0) return;
        if (comptime is_windows) {
            return core_io.poller.windowsSendAllBlocking(self.stream.socket.handle, io, data);
        } else {
            const fd = self.stream.socket.handle;
            const send_flags: u32 = if (@hasDecl(std.posix.MSG, "NOSIGNAL")) std.posix.MSG.NOSIGNAL else 0;
            var off: usize = 0;
            while (off < data.len) {
                const rc = std.posix.system.sendto(fd, data[off..].ptr, data.len - off, send_flags, null, 0);
                const n: isize = @bitCast(rc);
                if (n > 0) {
                    off += @intCast(n);
                    continue;
                }
                const err = std.posix.errno(rc);
                if (err == .INTR) {
                    try io.checkCancel();
                    continue;
                }
                if (err == .AGAIN) return error.WouldBlock;
                return error.WriteFailed;
            }
        }
    }

    pub fn close(self: *TcpStream, io: Io) void {
        if (comptime is_windows) {
            if (core_io.poller.isValid(self.stream.socket.handle)) {
                core_io.poller.closeSocket(self.stream.socket.handle);
                self.stream.socket.handle = core_io.poller.invalid_socket;
            }
            if (self.owns_wsa) {
                self.owns_wsa = false;
                core_io.poller.wsaRelease();
            }
            return;
        }
        self.stream.close(io);
    }
};

pub const UdpSocket = struct {
    socket: net.Socket,
    bound_addr: core_io.Address,

    pub fn bind(io: Io, addr: core_io.Address) !UdpSocket {
        const ip = toIpAddress(addr);
        const sock = try ip.bind(io, .{ .mode = .dgram });
        return .{
            .socket = sock,
            .bound_addr = fromIpAddress(sock.address),
        };
    }

    /// Adopts an already-bound UDP socket FD (e.g. systemd `LISTEN_FDS` for QUIC/HTTP/3).
    pub fn fromInheritedFd(fd: net.Socket.Handle, addr: core_io.Address) UdpSocket {
        if (comptime !is_windows) {
            core_io.poller.setCloseOnExec(fd);
        }
        return .{
            .socket = .{
                .handle = fd,
                .address = toIpAddress(addr),
            },
            .bound_addr = addr,
        };
    }

    pub const RecvPacket = struct {
        peer: core_io.Address,
        len: usize,
    };

    /// Sends a bounded batch of datagrams via Zig 0.17 `Socket.sendMany` (`sendmmsg` on Linux).
    pub fn sendBatch(self: *const UdpSocket, io: Io, batch: []const core_io.Datagram) !u32 {
        assert(batch.len <= core_io.datagram_batch_max);
        var addrs: [core_io.datagram_batch_max]net.IpAddress = undefined;
        var msgs: [core_io.datagram_batch_max]net.OutgoingMessage = undefined;
        for (batch, 0..) |dg, i| {
            addrs[i] = toIpAddress(dg.peer);
            msgs[i] = .{
                .address = &addrs[i],
                .data_ptr = dg.data.ptr,
                .data_len = dg.data.len,
            };
        }
        try self.socket.sendMany(io, msgs[0..batch.len], .{});
        return @intCast(batch.len);
    }

    pub fn receiveOne(self: *const UdpSocket, io: Io, out: []u8) !RecvPacket {
        const msg = try self.socket.receive(io, out);
        return .{
            .peer = fromIpAddress(msg.from),
            .len = msg.data.len,
        };
    }

    // Threaded creates AFD handles directly, not Winsock SOCKETs. Its Windows
    // batch path cannot submit net_receive, but AFD can wait for readability
    // with a kernel timeout through the normal cancelable Io operation.
    fn waitDatagramWindows(self: *const UdpSocket, io: Io, deadline: Io.Timeout) net.Socket.ReceiveTimeoutError!void {
        const w = std.os.windows;
        const PollInfo = extern struct {
            timeout: w.LARGE_INTEGER,
            count: w.ULONG = 1,
            exclusive: w.ULONG = 0,
            handle: w.HANDLE,
            events: w.ULONG = 1, // AFD_POLL_RECEIVE
            status: w.NTSTATUS = .SUCCESS,
        };
        // Negative NT intervals are relative and use 100ns units. Round up
        // so the remaining fraction of a tick cannot become an early timeout.
        const ns = @max(0, deadline.toDurationFromNow(io).?.raw.nanoseconds);
        var poll: PollInfo = .{
            .timeout = -std.math.lossyCast(i64, (ns +| 99) / 100),
            .handle = self.socket.handle,
        };
        const result = (try io.operate(.{ .device_io_control = .{
            .file = .{ .handle = self.socket.handle, .flags = .{ .nonblocking = true } },
            .code = w.IOCTL.AFD.POLL,
            .in = std.mem.asBytes(&poll),
            .out = std.mem.asBytes(&poll),
        } })).device_io_control;
        switch (result.u.Status) {
            .SUCCESS => {
                if (poll.count == 0) return error.Timeout;
                if (poll.status != .SUCCESS) return w.unexpectedStatus(poll.status);
            },
            .TIMEOUT => return error.Timeout,
            .INSUFFICIENT_RESOURCES => return error.SystemResources,
            else => |status| return w.unexpectedStatus(status),
        }
    }

    /// Receives the next datagram for a listener that must outlive one bad datagram.
    /// `error.PortUnreachable` (an ICMP report queued by an earlier send),
    /// `error.MessageOversize` (a datagram larger than `out`) and a datagram
    /// flagged `trunc` (cut to fit `out`, as POSIX `std.Io.Threaded` reports it)
    /// each consume one queued event and leave the socket usable, so the receive
    /// is repeated. Every other error, including cancelation and descriptor or
    /// resource errors, is returned at once. The timeout is fixed to one deadline
    /// up front and bounds all the repeated receives together. Use a single
    /// receiver per listener so readiness cannot be consumed by a competing read.
    /// On Windows a buffer larger than ULONG is rejected before receiving.
    pub fn receiveListener(self: *const UdpSocket, io: Io, out: []u8, timeout: Io.Timeout) net.Socket.ReceiveTimeoutError!RecvPacket {
        const deadline = timeout.toDeadline(io);
        // An unrepresentable WSABUF length fails before consuming anything.
        if (is_windows and out.len > std.math.maxInt(u32)) return error.MessageOversize;
        // Keep custom Io implementations on their own timed receive path.
        const poll_windows = is_windows and deadline != .none and
            io.vtable.operate == Io.Threaded.global_single_threaded.io().vtable.operate;
        while (true) {
            if (poll_windows) try self.waitDatagramWindows(io, deadline);
            if (self.socket.receiveTimeout(io, out, if (poll_windows) .none else deadline)) |msg| {
                if (!msg.flags.trunc) return .{
                    .peer = fromIpAddress(msg.from),
                    .len = msg.data.len,
                };
            } else |err| switch (err) {
                error.PortUnreachable, error.MessageOversize => {},
                else => |e| return e,
            }
            // A skipped datagram is ready at once, so the wait itself never times out
            // while they keep arriving. Check the deadline here instead.
            if (deadline.toDurationFromNow(io)) |left| {
                if (left.raw.nanoseconds <= 0) return error.Timeout;
            }
        }
    }

    pub fn close(self: *UdpSocket, io: Io) void {
        self.socket.close(io);
    }
};

/// Replays scripted receive outcomes so a test can drive `receiveListener` without a socket.
const ScriptedReceive = struct {
    outcomes: []const Outcome,
    receives: usize = 0,
    clock_reads: u32 = 0,
    /// Receives that ran straight through `operate`, which `Io` does only for `.none`.
    untimed_receives: usize = 0,
    /// The timeout handed to each receive that ran through the timed batch path.
    timeouts: [8]Io.Timeout = undefined,
    timed_receives: usize = 0,

    const Outcome = union(enum) {
        /// A complete two-byte datagram.
        datagram,
        /// A datagram cut to fit the buffer, flagged `trunc`.
        truncated,
        failure: net.Socket.ReceiveError,
    };

    fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const self: *ScriptedReceive = @ptrCast(@alignCast(userdata.?));
        self.untimed_receives += 1;
        return self.replay(operation);
    }

    fn replay(self: *ScriptedReceive, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const op = operation.net_receive;
        // A test that reads past its script fails instead of blocking.
        if (self.receives >= self.outcomes.len) return error.Canceled;
        const outcome = self.outcomes[self.receives];
        self.receives += 1;
        const msg = &op.message_buffer[0];
        msg.from = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40000 } };
        msg.flags = .{ .eor = false, .trunc = false, .ctrunc = false, .oob = false, .errqueue = false };
        switch (outcome) {
            .failure => |err| {
                if (err == error.Canceled) return error.Canceled;
                return .{ .net_receive = .{ err, 0 } };
            },
            .datagram => {
                const payload = "ok";
                @memcpy(op.data_buffer[0..payload.len], payload);
                msg.data = op.data_buffer[0..payload.len];
            },
            .truncated => {
                @memset(op.data_buffer, 'x');
                msg.data = op.data_buffer;
                msg.flags.trunc = true;
            },
        }
        return .{ .net_receive = .{ null, 1 } };
    }

    /// Runs the single receive of a timed wait at once, as a ready socket would,
    /// and records the timeout it was given.
    fn awaitReady(userdata: ?*anyopaque, batch: *Io.Batch, timeout: Io.Timeout) Io.Batch.AwaitConcurrentError!void {
        const self: *ScriptedReceive = @ptrCast(@alignCast(userdata.?));
        // A test that times more receives than it can record fails instead of overflowing.
        if (self.timed_receives >= self.timeouts.len) return error.Canceled;
        self.timeouts[self.timed_receives] = timeout;
        self.timed_receives += 1;
        const index = batch.submitted.head;
        const result = try self.replay(batch.storage[index.toIndex()].submission.operation);
        batch.submitted = .empty;
        batch.storage[index.toIndex()] = .{ .completion = .{ .node = .{ .next = .none }, .result = result } };
        batch.completed = .{ .head = index, .tail = index };
    }

    /// A clock that advances 40ns each time it is read.
    fn now(userdata: ?*anyopaque, _: Io.Clock) Io.Timestamp {
        const self: *ScriptedReceive = @ptrCast(@alignCast(userdata.?));
        self.clock_reads += 1;
        return .fromNanoseconds(40 * @as(i96, self.clock_reads));
    }

    fn run(self: *ScriptedReceive, timeout: Io.Timeout) net.Socket.ReceiveTimeoutError!UdpSocket.RecvPacket {
        var out: [16]u8 = undefined;
        return self.runWithBuffer(timeout, &out);
    }

    fn runWithBuffer(self: *ScriptedReceive, timeout: Io.Timeout, out: []u8) net.Socket.ReceiveTimeoutError!UdpSocket.RecvPacket {
        var vtable = Io.failing.vtable.*;
        vtable.operate = operate;
        vtable.batchAwaitConcurrent = awaitReady;
        vtable.now = now;
        const io: Io = .{ .userdata = self, .vtable = &vtable };
        const sock: UdpSocket = .{
            .socket = .{ .handle = undefined, .address = .{ .ip4 = .loopback(3478) } },
            .bound_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 3478 },
        };
        return sock.receiveListener(io, out, timeout);
    }

    /// Asserts every receive took the timed batch path with the same absolute deadline.
    fn expectDeadlineOnEveryReceive(self: *const ScriptedReceive, deadline_ns: i96) !void {
        try std.testing.expectEqual(@as(usize, 0), self.untimed_receives);
        try std.testing.expectEqual(self.receives, self.timed_receives);
        for (self.timeouts[0..self.timed_receives]) |t| {
            try std.testing.expectEqual(Io.Clock.awake, t.deadline.clock);
            try std.testing.expectEqual(deadline_ns, t.deadline.raw.nanoseconds);
        }
    }
};

test "a UDP listener receive skips per-datagram errors and returns the next datagram" {
    var script: ScriptedReceive = .{ .outcomes = &.{ .{ .failure = error.PortUnreachable }, .{ .failure = error.MessageOversize }, .datagram } };
    const pkt = try script.run(.none);
    try std.testing.expectEqual(@as(usize, 2), pkt.len);
    try std.testing.expectEqual(@as(u16, 40000), pkt.peer.port);
    try std.testing.expectEqual(@as(usize, 3), script.receives);
    // Without a timeout every receive waits untimed and no deadline is checked.
    try std.testing.expectEqual(@as(usize, 3), script.untimed_receives);
    try std.testing.expectEqual(@as(usize, 0), script.timed_receives);
    try std.testing.expectEqual(@as(u32, 0), script.clock_reads);
}

test "a UDP listener receive skips a truncated datagram and returns the next complete one" {
    // The 1000ns timeout becomes the deadline 1040ns once; the clock never reaches it.
    var script: ScriptedReceive = .{ .outcomes = &.{ .truncated, .datagram } };
    const pkt = try script.run(.{ .duration = .{ .raw = .fromNanoseconds(1000), .clock = .awake } });
    try std.testing.expectEqual(@as(usize, 2), pkt.len);
    try std.testing.expectEqual(@as(u16, 40000), pkt.peer.port);
    try std.testing.expectEqual(@as(usize, 2), script.receives);
    try script.expectDeadlineOnEveryReceive(1040);
}

test "a UDP listener receive times out on a relative timeout despite repeated per-datagram errors" {
    // The 100ns timeout becomes the deadline 140ns once; the third error is read past it.
    const e: ScriptedReceive.Outcome = .{ .failure = error.PortUnreachable };
    var script: ScriptedReceive = .{ .outcomes = &.{ e, e, e, e, e } };
    try std.testing.expectError(error.Timeout, script.run(.{ .duration = .{ .raw = .fromNanoseconds(100), .clock = .awake } }));
    try std.testing.expectEqual(@as(usize, 3), script.receives);
    try script.expectDeadlineOnEveryReceive(140);
}

test "a UDP listener receive times out on an absolute deadline despite truncated datagrams and errors" {
    // The deadline 160ns stays fixed; the clock reads 40, 80, 120 and 160 after the four
    // skipped receives, so the complete datagram queued behind them is never read.
    var script: ScriptedReceive = .{ .outcomes = &.{ .truncated, .{ .failure = error.MessageOversize }, .truncated, .{ .failure = error.PortUnreachable }, .datagram } };
    try std.testing.expectError(error.Timeout, script.run(.{ .deadline = .{ .raw = .fromNanoseconds(160), .clock = .awake } }));
    try std.testing.expectEqual(@as(usize, 4), script.receives);
    try script.expectDeadlineOnEveryReceive(160);
}

test "a UDP listener receive returns cancelation and fatal errors without retrying" {
    const stops = [_]net.Socket.ReceiveError{ error.Canceled, error.SystemResources, error.ProcessFdQuotaExceeded, error.NetworkDown };
    for (stops) |stop| {
        // A skipped datagram first still leaves the stopping error to end the receive.
        var script: ScriptedReceive = .{ .outcomes = &.{ .{ .failure = error.PortUnreachable }, .truncated, .{ .failure = stop }, .datagram } };
        try std.testing.expectError(stop, script.run(.none));
        try std.testing.expectEqual(@as(usize, 3), script.receives);
    }
}

fn readExactWithTimeout(stream: *const TcpStream, io: Io, out: []u8) !void {
    stream.setTimeouts(2000, 2000);
    var total: usize = 0;
    while (total < out.len) {
        const n = try stream.read(io, out[total..]);
        if (n == 0) return error.UnexpectedEof;
        total += n;
    }
}

fn runPollerLoopbackExchange(io: Io, bind_ip: net.IpAddress, req_msg: []const u8, resp_msg: []const u8) anyerror!void {
    var listener = try TcpListener.bindIp(io, bind_ip, 8);
    var listener_open = true;
    defer if (listener_open) listener.close(io);

    const bound_ip = listener.boundIp();
    const bound_port: u16 = switch (bound_ip) {
        .ip4 => |v4| v4.port,
        .ip6 => |v6| v6.port,
    };
    try std.testing.expect(bound_port > 0);
    if (bound_ip == .ip6) {
        // IPv6-only listeners report 0.0.0.0 in legacy IPv4 bound_addr so callers do not dial 127.0.0.1.
        try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, listener.bound_addr.ip_v4);
    }

    // On Windows, SO_EXCLUSIVEADDRUSE rejects a second listener bound to the same IP:port.
    if (comptime is_windows) {
        if (TcpListener.bindIp(io, bound_ip, 8)) |dup| {
            var dup_listener = dup;
            dup_listener.close(io);
            return error.ExpectedExclusiveBindFailure;
        } else |err| {
            try std.testing.expect(err == error.AddressInUse or err == error.AccessDenied);
        }
    }

    try std.testing.expect(listener.setListenerNonBlocking());

    var p = core_io.poller.Poller(4){};
    try std.testing.expect(p.add(listener.handle(), 1, true, false));
    try std.testing.expectEqual(@as(usize, 0), p.wait(0));

    var client = try TcpStream.connectIp(io, bound_ip);
    var client_open = true;
    defer if (client_open) client.close(io);

    p.clear();
    try std.testing.expect(p.add(listener.handle(), 1, true, false));
    try std.testing.expect(p.wait(1000) >= 1);
    const ev_accept = p.entry(0);
    try std.testing.expect(ev_accept.readable);
    try std.testing.expect(!ev_accept.err);

    const accepted = switch (core_io.poller.acceptPeerNonBlocking(listener.handle())) {
        .accepted => |peer| peer,
        else => return error.ExpectedAcceptedPeer,
    };
    const srv_sock = accepted.handle;
    var srv_open = true;
    defer if (srv_open) core_io.poller.closeSocket(srv_sock);

    // Close the listener while the raw accepted socket is still active to verify
    // that closing the listener does not tear down active poller connections.
    listener.close(io);
    listener_open = false;

    try client.writeAll(io, req_msg);

    var rx_buf: [64]u8 = undefined;
    var rx_len: usize = 0;
    for (0..16) |_| {
        p.clear();
        try std.testing.expect(p.add(srv_sock, 2, true, false));
        try std.testing.expect(p.wait(1000) >= 1);
        switch (core_io.poller.recvNonBlocking(srv_sock, rx_buf[rx_len..])) {
            .bytes => |n| {
                rx_len += n;
                if (rx_len >= req_msg.len) break;
            },
            .would_block => continue,
            else => return error.UnexpectedRecvOutcome,
        }
    }
    try std.testing.expectEqualStrings(req_msg, rx_buf[0..rx_len]);

    var tx_off: usize = 0;
    for (0..16) |_| {
        p.clear();
        try std.testing.expect(p.add(srv_sock, 3, false, true));
        try std.testing.expect(p.wait(1000) >= 1);
        switch (core_io.poller.sendNonBlocking(srv_sock, resp_msg[tx_off..])) {
            .bytes => |n| {
                tx_off += n;
                if (tx_off >= resp_msg.len) break;
            },
            .would_block => continue,
            else => return error.UnexpectedSendOutcome,
        }
    }
    try std.testing.expectEqual(resp_msg.len, tx_off);

    var cli_rx: [64]u8 = undefined;
    try readExactWithTimeout(&client, io, cli_rx[0..resp_msg.len]);
    try std.testing.expectEqualStrings(resp_msg, cli_rx[0..resp_msg.len]);

    // Close accepted socket and client, then open a fresh listener afterward.
    core_io.poller.closeSocket(srv_sock);
    srv_open = false;
    client.close(io);
    client_open = false;

    var rebound = try TcpListener.bindIp(io, bind_ip, 8);
    defer rebound.close(io);
    try std.testing.expect(rebound.setListenerNonBlocking());
    var client2 = try TcpStream.connectIp(io, rebound.boundIp());
    defer client2.close(io);

    p.clear();
    try std.testing.expect(p.add(rebound.handle(), 4, true, false));
    try std.testing.expect(p.wait(1000) >= 1);
    const accepted2 = switch (core_io.poller.acceptPeerNonBlocking(rebound.handle())) {
        .accepted => |peer| peer,
        else => return error.ExpectedAcceptedPeerAfterRebind,
    };
    core_io.poller.closeSocket(accepted2.handle);
}

test "os_driver live TCP loopback accept, connect, echo, and read timeout without Debug panic" {
    const io = std.testing.io;

    var listener = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    try std.testing.expect(listener.bound_addr.port > 0);

    // When no client has connected yet, acceptIfReady returns null without blocking
    // and restores the listener's original blocking flags.
    try std.testing.expect((try listener.acceptIfReady()) == null);

    var client = try TcpStream.connect(io, listener.bound_addr);
    defer client.close(io);

    var server = try listener.accept(io);
    defer server.close(io);

    const ping = "ping-sluice-tcp";
    try client.writeAll(io, ping);
    var rx: [64]u8 = undefined;
    try readExactWithTimeout(&server, io, rx[0..ping.len]);
    try std.testing.expectEqualStrings(ping, rx[0..ping.len]);

    const pong = "pong-sluice-tcp";
    try server.writeAll(io, pong);
    try readExactWithTimeout(&client, io, rx[0..pong.len]);
    try std.testing.expectEqualStrings(pong, rx[0..pong.len]);

    // Idle peer timeout returns error.WouldBlock instead of panicking in Debug builds.
    server.setTimeouts(20, 20);
    try std.testing.expectError(error.WouldBlock, server.read(io, &rx));
}

test "os_driver IPv4 and IPv6 loopback poller exchange, exclusive bind, and re-bind after close" {
    const io = std.testing.io;

    try runPollerLoopbackExchange(
        io,
        .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } },
        "hello-sluice-v4",
        "reply-sluice-v4",
    );

    runPollerLoopbackExchange(
        io,
        .{ .ip6 = net.Ip6Address.loopback(0) },
        "hello-sluice-v6",
        "reply-sluice-v6",
    ) catch |err| switch (err) {
        // Environments without an IPv6 loopback interface skip the IPv6 leg cleanly.
        error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => {},
        else => return err,
    };
}

test "os_driver listener rebinds the same saved port after close and supports drain-restart opt-out" {
    const io = std.testing.io;

    // 1. Default bindIp uses exclusive binding and rebinds the same port after client-initiated close.
    var first = try TcpListener.bindIp(io, .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } }, 8);
    var first_open = true;
    defer if (first_open) first.close(io);
    const saved_ip = first.boundIp();
    try std.testing.expect(saved_ip.ip4.port > 0);

    var client1 = try TcpStream.connectIp(io, saved_ip);
    var client1_open = true;
    defer if (client1_open) client1.close(io);
    var server1 = try first.accept(io);
    var server1_open = true;
    defer if (server1_open) server1.close(io);

    try client1.writeAll(io, "rebind-check");
    var rx: [32]u8 = undefined;
    try readExactWithTimeout(&server1, io, rx[0.."rebind-check".len]);
    try std.testing.expectEqualStrings("rebind-check", rx[0.."rebind-check".len]);

    // Client initiates active close so TIME_WAIT is held by the client's ephemeral port.
    client1.close(io);
    client1_open = false;
    server1.setTimeouts(1000, 1000);
    try std.testing.expectEqual(@as(usize, 0), try server1.read(io, &rx));
    server1.close(io);
    server1_open = false;
    first.close(io);
    first_open = false;

    var second = try TcpListener.bindIp(io, saved_ip, 8);
    defer second.close(io);
    try std.testing.expectEqual(saved_ip.ip4.port, second.boundIp().ip4.port);

    // 2. With exclusive_address_use = false, fixed-port restart succeeds while an accepted
    // connection from the closed listener is still open AND after the server closes it into TIME_WAIT.
    var drain_first = try TcpListener.bindIpWithOptions(
        io,
        .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } },
        8,
        .{ .exclusive_address_use = false },
    );
    var drain_first_open = true;
    defer if (drain_first_open) drain_first.close(io);
    const drain_ip = drain_first.boundIp();

    var drain_cli = try TcpStream.connectIp(io, drain_ip);
    var drain_cli_open = true;
    defer if (drain_cli_open) drain_cli.close(io);
    var drain_srv = try drain_first.accept(io);
    var drain_srv_open = true;
    defer if (drain_srv_open) drain_srv.close(io);

    // Close the first listener while drain_srv is still actively open.
    drain_first.close(io);
    drain_first_open = false;

    var drain_second = try TcpListener.bindIpWithOptions(
        io,
        drain_ip,
        8,
        .{ .exclusive_address_use = false },
    );
    var drain_second_open = true;
    defer if (drain_second_open) drain_second.close(io);
    try std.testing.expectEqual(drain_ip.ip4.port, drain_second.boundIp().ip4.port);
    drain_second.close(io);
    drain_second_open = false;

    // Now have the server initiate active close (entering TIME_WAIT on drain_ip) and rebind again.
    drain_srv.close(io);
    drain_srv_open = false;
    drain_cli.close(io);
    drain_cli_open = false;

    var drain_third = try TcpListener.bindIpWithOptions(
        io,
        drain_ip,
        8,
        .{ .exclusive_address_use = false },
    );
    defer drain_third.close(io);
    try std.testing.expectEqual(drain_ip.ip4.port, drain_third.boundIp().ip4.port);
}

test "os_driver live UDP loopback batched sendBatch and receiveOne" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var srv = try UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv.close(io);
    var cli = try UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli.close(io);

    const batch = [_]core_io.Datagram{
        .{ .peer = srv.bound_addr, .data = "quic-pkt-1" },
        .{ .peer = srv.bound_addr, .data = "quic-pkt-2" },
    };
    const sent = try cli.sendBatch(io, &batch);
    try std.testing.expectEqual(@as(u32, 2), sent);

    var rx1: [core_io.datagram_bytes_max]u8 = undefined;
    var rx2: [core_io.datagram_bytes_max]u8 = undefined;
    const p1 = try srv.receiveOne(io, &rx1);
    const p2 = try srv.receiveOne(io, &rx2);
    try std.testing.expectEqualStrings("quic-pkt-1", rx1[0..p1.len]);
    try std.testing.expectEqualStrings("quic-pkt-2", rx2[0..p2.len]);
}

test "acceptIfReady preserves native IPv6 and formats the full address without a port" {
    var buf: core_io.Address.IpBuffer = undefined;
    const full = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    const peer = core_io.Address.fromPeer(.{ .ip6 = try net.Ip6Address.parse(full, 443) });
    try std.testing.expectEqualStrings(full, peer.formatIp(&buf));
    try std.testing.expect(!peer.eql(.{ .ip_v4 = @splat(0), .port = 443 }));

    const io = std.testing.io;
    var listener = TcpListener.bindIp(io, .{ .ip6 = net.Ip6Address.loopback(0) }, 8) catch |err| switch (@as(anyerror, err)) {
        error.AddressUnavailable, error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer listener.close(io);
    var client = try TcpStream.connectIp(io, listener.boundIp());
    defer client.close(io);
    var poll = core_io.poller.Poller(4){};
    try std.testing.expect(poll.add(listener.handle(), 1, true, false));
    try std.testing.expect(poll.wait(1000) >= 1);
    var stream = (try listener.acceptIfReady()) orelse return error.ExpectedAcceptedPeer;
    defer stream.close(io);
    try std.testing.expectEqualStrings("::1", stream.peer_addr.formatIp(&buf));
    try std.testing.expectEqual(stream.stream.socket.address.ip6.port, stream.peer_addr.port);
}

test "acceptIfReady captures client peer_addr, full socket address, and ephemeral port" {
    const io = std.testing.io;
    var listener = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    try std.testing.expect((try listener.acceptIfReady()) == null);

    var client = try TcpStream.connect(io, listener.bound_addr);
    defer client.close(io);
    try std.testing.expect(client.stream.socket.address == .ip4);
    try std.testing.expect(client.stream.socket.address.ip4.port != 0);
    try std.testing.expect(client.stream.socket.address.ip4.port != listener.bound_addr.port);

    var accepted: ?TcpStream = null;
    var tries: u32 = 0;
    while (accepted == null and tries < 200) : (tries += 1) {
        accepted = try listener.acceptIfReady();
        if (accepted == null) std.atomic.spinLoopHint();
    }
    try std.testing.expect(accepted != null);
    var srv_stream = accepted.?;
    defer srv_stream.close(io);

    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, srv_stream.peer_addr.ip_v4);
    try std.testing.expect(srv_stream.peer_addr.port != 0);
    try std.testing.expect(srv_stream.peer_addr.port != listener.bound_addr.port);
    try std.testing.expect(srv_stream.stream.socket.address == .ip4);
    try std.testing.expectEqual(srv_stream.peer_addr.port, srv_stream.stream.socket.address.ip4.port);
}

test "acceptIfReady and acceptNonBlocking recover from EMFILE on the same listener and fail with AcceptFailed on closed listener" {
    const io = std.testing.io;
    var listener = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    var listener_open = true;
    defer if (listener_open) listener.close(io);

    if (comptime !is_windows) {
        var orig_rlim: std.posix.rlimit = undefined;
        if (std.posix.errno(std.posix.system.getrlimit(.NOFILE, &orig_rlim)) != .SUCCESS or orig_rlim.cur == 0) {
            return error.SkipZigTest;
        }
        var filler_fds: [64]core_io.poller.SocketHandle = undefined;
        var filler_len: usize = 0;
        var max_seen_fd: core_io.poller.SocketHandle = listener.handle();
        defer for (filler_fds[0..filler_len]) |ffd| core_io.poller.closeSocket(ffd);
        while (filler_len < filler_fds.len) {
            const d_rc = std.posix.system.dup(listener.handle());
            if (std.posix.errno(d_rc) != .SUCCESS) break;
            const dfd: core_io.poller.SocketHandle = @intCast(d_rc);
            filler_fds[filler_len] = dfd;
            filler_len += 1;
            if (dfd > max_seen_fd) {
                max_seen_fd = dfd;
                break;
            }
        }
        const cap_cur: std.posix.rlim_t = @intCast(max_seen_fd + 1);
        if (cap_cur > orig_rlim.max) return error.SkipZigTest;
        const capped_lim = std.posix.rlimit{
            .cur = cap_cur,
            .max = orig_rlim.max,
        };

        // 1. Verify acceptNonBlocking under EMFILE.
        // Note: on macOS/XNU, accept_nocancel dequeues and closes the pending child
        // socket from so_comp when falloc fails with EMFILE, so each exhausted
        // accept assertion queues its own client connection.
        var client1 = try TcpStream.connect(io, listener.bound_addr);
        defer client1.close(io);

        var p = core_io.Poller(2){};
        try std.testing.expect(p.add(listener.handle(), 1, true, false));
        try std.testing.expect(p.wait(1000) >= 1);

        if (std.posix.errno(std.posix.system.setrlimit(.NOFILE, &capped_lim)) != .SUCCESS) {
            return error.SkipZigTest;
        }
        const nb_out = blk: {
            defer _ = std.posix.system.setrlimit(.NOFILE, &orig_rlim);
            break :blk core_io.poller.acceptNonBlocking(listener.handle());
        };
        try std.testing.expect(nb_out.isRecoverableError());
        try std.testing.expect(!nb_out.isFatalListenerError());
        try std.testing.expectEqual(@as(?core_io.poller.AcceptError, .resource_exhausted), nb_out.errorKind());

        // Drain any remaining queued connection from step 1 (Linux keeps client1 queued).
        if (try listener.acceptIfReady()) |s1| {
            var stream1 = s1;
            stream1.close(io);
        }

        // 2. Verify TcpListener.acceptIfReady under EMFILE with a fresh queued client.
        var client2 = try TcpStream.connect(io, listener.bound_addr);
        defer client2.close(io);

        p.clear();
        try std.testing.expect(p.add(listener.handle(), 1, true, false));
        try std.testing.expect(p.wait(1000) >= 1);

        if (std.posix.errno(std.posix.system.setrlimit(.NOFILE, &capped_lim)) != .SUCCESS) {
            return error.SkipZigTest;
        }
        const if_ready_out = blk: {
            defer _ = std.posix.system.setrlimit(.NOFILE, &orig_rlim);
            break :blk listener.acceptIfReady();
        };
        try std.testing.expectError(error.SystemResources, if_ready_out);
    }

    // 3. Without reopening the listener, a subsequent connection is accepted cleanly.
    var client3 = try TcpStream.connect(io, listener.bound_addr);
    defer client3.close(io);

    var accepted: ?TcpStream = null;
    for (0..40) |_| {
        accepted = try listener.acceptIfReady();
        if (accepted != null) break;
        try io.sleep(Io.Duration.fromMilliseconds(5), .awake);
    }
    var srv_stream = accepted orelse return error.AcceptTimeout;
    srv_stream.close(io);
    while (try listener.acceptIfReady()) |extra| {
        var extra_stream = extra;
        extra_stream.close(io);
    }

    // Once the listener is closed, acceptIfReady reports error.AcceptFailed (.listener_invalid).
    listener.close(io);
    listener_open = false;
    var stale_listener = listener;
    stale_listener.server.socket.handle = core_io.poller.invalid_socket;
    try std.testing.expectError(error.AcceptFailed, stale_listener.acceptIfReady());
}

test "UDP timed listener skips oversize, expires and leaves no pending receive" {
    const io = std.testing.io;
    const loop: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 };
    var srv = try UdpSocket.bind(io, loop);
    defer srv.close(io);
    var cli = try UdpSocket.bind(io, loop);
    defer cli.close(io);
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } };
    var buf: [4]u8 = undefined;
    _ = try cli.sendBatch(io, &.{.{ .peer = srv.bound_addr, .data = "too long" }});
    _ = try cli.sendBatch(io, &.{.{ .peer = srv.bound_addr, .data = "ping" }});
    const ping = try srv.receiveListener(io, &buf, timeout);
    try std.testing.expectEqualStrings("ping", buf[0..ping.len]);
    try std.testing.expect(ping.peer.eql(cli.bound_addr));
    const started = Io.Clock.awake.now(io);
    try std.testing.expectError(error.Timeout, srv.receiveListener(io, &buf, .{
        .duration = .{ .raw = .fromMilliseconds(20), .clock = .awake },
    }));
    try std.testing.expect(Io.Clock.awake.now(io).nanoseconds - started.nanoseconds >= std.time.ns_per_ms);
    _ = try cli.sendBatch(io, &.{.{ .peer = srv.bound_addr, .data = "next" }});
    const next = try srv.receiveListener(io, &buf, timeout.toDeadline(io));
    try std.testing.expectEqualStrings("next", buf[0..next.len]);
}

test "UDP Windows listener rejects an unrepresentable buffer before receiving" {
    if (!is_windows or @bitSizeOf(usize) <= 32) return error.SkipZigTest;
    // Reserve address space without committing 4 GiB of physical storage.
    const w = std.os.windows;
    var base: ?*anyopaque = null;
    var len: usize = 1 << 32;
    const process = w.GetCurrentProcess();
    if (w.ntdll.NtAllocateVirtualMemory(process, @ptrCast(&base), 0, &len, .{ .RESERVE = true }, .{ .NOACCESS = true }) != .SUCCESS)
        return error.SkipZigTest;
    defer {
        var size: usize = 0;
        _ = w.ntdll.NtFreeVirtualMemory(process, @ptrCast(&base), &size, .{ .RELEASE = true });
    }
    // An empty script returns Canceled instead of hanging if the guard regresses.
    var script: ScriptedReceive = .{ .outcomes = &.{} };
    const bytes: [*]u8 = @ptrCast(base.?);
    try std.testing.expectError(error.MessageOversize, script.runWithBuffer(.none, bytes[0..len]));
    try std.testing.expectEqual(0, script.untimed_receives);
}

test "UDP timed Windows listener can be canceled while polling" {
    if (!is_windows) return error.SkipZigTest;
    const io = std.testing.io;
    var srv = try UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv.close(io);
    var buf: [4]u8 = undefined;
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(3000), .clock = .awake } };
    var task = try io.concurrent(UdpSocket.receiveListener, .{ &srv, io, &buf, timeout });
    defer _ = task.cancel(io) catch {};
    try io.sleep(.fromMilliseconds(20), .awake);
    try std.testing.expectError(error.Canceled, task.cancel(io));
}

test "UDP IPv6 retains the bound address and sender for replies" {
    const io = std.testing.io;
    const loop = core_io.Address.fromPeer(.{ .ip6 = net.Ip6Address.loopback(0) });
    var srv = UdpSocket.bind(io, loop) catch |err| switch (@as(anyerror, err)) {
        error.AddressUnavailable, error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer srv.close(io);
    try std.testing.expect(srv.bound_addr.ip_v6 != null);
    try std.testing.expectEqual(loop.ip_v6.?, srv.bound_addr.ip_v6.?);
    var cli = try UdpSocket.bind(io, loop);
    defer cli.close(io);
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } };
    var buf: [32]u8 = undefined;
    try std.testing.expectEqual(@as(u32, 1), try cli.sendBatch(io, &.{.{ .peer = srv.bound_addr, .data = "ping" }}));
    const ping = try srv.receiveListener(io, &buf, timeout);
    try std.testing.expectEqualStrings("ping", buf[0..ping.len]);
    try std.testing.expect(ping.peer.eql(cli.bound_addr));
    try std.testing.expectEqual(@as(u32, 1), try srv.sendBatch(io, &.{.{ .peer = ping.peer, .data = "pong" }}));
    const pong = try cli.receiveListener(io, &buf, timeout);
    try std.testing.expectEqualStrings("pong", buf[0..pong.len]);
    try std.testing.expect(pong.peer.eql(srv.bound_addr));
}

test "IPv6 socket conversion retains link-local interface without exporting it in headers" {
    var ip = try net.Ip6Address.parse("fe80::42", 1234);
    ip.interface.index = 7;
    const addr = fromIpAddress(.{ .ip6 = ip });
    try std.testing.expectEqual(ip, toIpAddress(addr).ip6);
    var other = addr;
    other.scope_id = 8;
    try std.testing.expect(!addr.eql(other));
    var buf: core_io.Address.IpBuffer = undefined;
    try std.testing.expectEqualStrings("fe80::42", addr.formatIp(&buf));
}
