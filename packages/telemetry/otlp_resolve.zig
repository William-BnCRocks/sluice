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
//! The parent owns the helper from the moment it exists. On Linux it is
//! forked and executed with raw system calls; a failed exec is reported over
//! a close-on-exec pipe, and the forked child is reaped and its pipes closed
//! before the error returns. macOS uses `posix_spawn`, which creates no child
//! when the exec fails, and Windows uses `CreateProcess` through std, which
//! behaves the same. No path waits for any process other than the helper.
//!
//! Helper output is one address per line, IPv4 dotted decimal or IPv6 text
//! without brackets or scope, followed by the line `end`. The helper leaves
//! out scoped and link-local IPv6 addresses, which need an interface that
//! this format cannot carry.

const std = @import("std");
const builtin = @import("builtin");
const IpAddress = std.Io.net.IpAddress;
const HostName = std.Io.net.HostName;
const Child = std.process.Child;
const native_os = builtin.os.tag;
const observe_windows_exit = builtin.is_test and native_os == .windows;

pub const addresses_max = 8;
/// Longest address line: 39 bytes of IPv6 text plus the newline.
pub const address_text_max = 39;
pub const output_bytes_max = addresses_max * (address_text_max + 1) + "end\n".len;
/// The system lookup reports no TTL, so a resolved list is reused for this
/// fixed age unless a connection to it fails first.
pub const cache_ms = 30_000;
/// Most argv entries before the host and lifetime arguments.
pub const command_args_max = 6;
/// Bytes of the helper argv, each argument NUL-terminated, including the
/// host and lifetime arguments.
pub const argv_bytes_max = 8192;
const lifetime_text_max = 10;
/// Exit status of a helper whose lifetime ran out.
pub const exit_expired = 3;
/// Exit status of a forked child whose exec failed.
const exit_exec_failed = 127;

/// Observable identity of a helper: the PID on POSIX, the process id on Windows.
pub const HelperId = if (native_os == .windows) u32 else std.posix.pid_t;

pub const SpawnError = error{
    HelperNotFound,
    HelperAccessDenied,
    HelperNotExecutable,
    HelperSpawnFailed,
    ResolverUnsupported,
} || std.Io.Cancelable;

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

/// False for addresses that cannot be dialed from their text alone: IPv6
/// addresses with a scope, and link-local IPv6 addresses, which need one.
pub fn dialable(address: IpAddress) bool {
    return switch (address) {
        .ip4 => true,
        .ip6 => |a| a.interface.isNone() and !(a.bytes[0] == 0xfe and a.bytes[1] & 0xc0 == 0x80),
    };
}

/// Writes `address` without port or brackets. Asserts that it is `dialable`,
/// so no scope is lost.
pub fn writeText(address: IpAddress, w: *std.Io.Writer) std.Io.Writer.Error!void {
    std.debug.assert(dialable(address));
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
        const address = IpAddress.parse(line, 0) catch return error.MalformedResolverOutput;
        if (!dialable(address)) return error.MalformedResolverOutput;
        out.add(address);
    }
    if (rest.len != 0 or out.len == 0) return error.MalformedResolverOutput;
    out.interleave();
    return out;
}

/// Helper process body: resolves `host` with the system lookup and writes
/// the address list to stdout. The process ends at once with status
/// `exit_expired` once `lifetime_ms` (decimal milliseconds) has passed.
pub fn helperMain(io: std.Io, host: []const u8, lifetime_ms: []const u8) !void {
    return serveHelper(io, host, lifetime_ms, lookupSystem);
}

/// `helperMain` with a replaceable lookup, for tests of the lifetime bound.
pub fn serveHelper(
    io: std.Io,
    host: []const u8,
    lifetime_ms: []const u8,
    comptime lookup: fn (std.Io, HostName) anyerror!Addresses,
) !void {
    HostName.validate(host) catch return error.InvalidResolverArguments;
    const lifetime = std.fmt.parseInt(u32, lifetime_ms, 10) catch return error.InvalidResolverArguments;
    var watchdog = try io.concurrent(expire, .{ io, lifetime });
    defer watchdog.cancel(io);
    const found = try lookup(io, .{ .bytes = host });
    var buf: [output_bytes_max]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    try writeOutput(&found, &stdout.interface);
    try stdout.interface.flush();
}

fn expire(io: std.Io, lifetime_ms: u32) void {
    io.sleep(.fromMilliseconds(lifetime_ms), .awake) catch return;
    hardExit(exit_expired);
}

/// Ends the process at once. Runs no exit handlers, `atexit` functions or
/// DLL detach routines, because the lookup may still hold resolver or loader
/// locks that they would wait for.
fn hardExit(status: u8) noreturn {
    switch (native_os) {
        .linux => std.os.linux.exit_group(status),
        .windows => {
            const windows = std.os.windows;
            _ = windows.ntdll.NtTerminateProcess(windows.current_process, @fromBackingInt(@as(u32, status)));
            std.process.abort();
        },
        else => if (builtin.link_libc) std.c._exit(status) else std.process.exit(status),
    }
}

fn lookupSystem(io: std.Io, host: HostName) anyerror!Addresses {
    var results: [32]HostName.LookupResult = undefined;
    var queue: std.Io.Queue(HostName.LookupResult) = .init(&results);
    var future = io.async(HostName.lookup, .{ host, io, &queue, .{ .port = 0 } });
    defer future.cancel(io) catch {};
    var out: Addresses = .{};
    while (queue.getOne(io)) |result| switch (result) {
        .address => |address| if (dialable(address)) out.add(address),
        .canonical_name => {},
    } else |err| switch (err) {
        error.Canceled => |e| return e,
        error.Closed => try future.await(io),
    }
    if (out.len == 0) return error.UnknownHostName;
    return out;
}

/// Checks a helper command for `Resolver`: 1 to `command_args_max` nonempty
/// arguments without NUL bytes that fit `argv_bytes_max` with any host.
pub fn validateCommand(command: []const []const u8) error{InvalidResolverCommand}!void {
    if (command.len == 0 or command.len > command_args_max) return error.InvalidResolverCommand;
    var bytes: usize = HostName.max_len + 1 + lifetime_text_max + 1;
    for (command) |arg| {
        if (arg.len == 0 or std.mem.indexOfScalar(u8, arg, 0) != null) return error.InvalidResolverCommand;
        bytes += arg.len + 1;
    }
    if (bytes > argv_bytes_max) return error.InvalidResolverCommand;
}

/// Fixed storage for one helper argv in the forms each platform needs.
const Argv = struct {
    bytes: [argv_bytes_max]u8 = undefined,
    ptrs: [command_args_max + 3]?[*:0]const u8 = undefined,
    slices: [command_args_max + 2][]const u8 = undefined,
    len: usize = 0,
    used: usize = 0,

    fn build(self: *Argv, command: []const []const u8, host: []const u8, lifetime: []const u8) void {
        self.len = 0;
        self.used = 0;
        for (command) |arg| self.add(arg);
        self.add(host);
        self.add(lifetime);
        self.ptrs[self.len] = null;
    }

    fn add(self: *Argv, arg: []const u8) void {
        std.debug.assert(self.used + arg.len < self.bytes.len);
        const at = self.used;
        @memcpy(self.bytes[at..][0..arg.len], arg);
        self.bytes[at + arg.len] = 0;
        self.ptrs[self.len] = self.bytes[at .. at + arg.len :0].ptr;
        self.slices[self.len] = self.bytes[at..][0..arg.len];
        self.len += 1;
        self.used += arg.len + 1;
    }

    fn posix(self: *const Argv) [*:null]const ?[*:0]const u8 {
        return self.ptrs[0..self.len :null].ptr;
    }
};

/// Parent side: a fixed-age cache of one host's addresses, refilled by at most
/// one helper process at a time. Not thread-safe; owned by the export worker,
/// except that `launches` and `last_helper` may be read from any thread.
pub const Resolver = struct {
    /// Helper argv before the host and lifetime arguments; see
    /// `validateCommand`. `command[0]` is a path and is not searched in PATH.
    /// Must outlive the resolver.
    command: []const []const u8,
    /// Environment passed to the helper on POSIX. Windows helpers inherit the
    /// process environment. Must outlive the resolver.
    environ: std.process.Environ = .empty,
    cached: Addresses = .{},
    /// Null when `cached` must be refreshed before use.
    fresh_until: ?std.Io.Clock.Timestamp = null,
    /// Helpers that started and were owned by this resolver. A command that
    /// cannot be executed starts none.
    launches: std.atomic.Value(u32) = .init(0),
    /// The most recent such helper, 0 before the first. It is reaped before
    /// `lookup` returns; see `observedRelease`.
    last_helper: std.atomic.Value(HelperId) = .init(0),
    exited_helper: if (observe_windows_exit) std.atomic.Value(HelperId) else void = if (observe_windows_exit) .init(0) else {},
    argv: Argv = .{},

    /// A Windows PID can already belong to another process by the time the
    /// exporter shuts down. Use the observation made on the owned process.
    pub fn observedRelease(self: *const Resolver, id: HelperId) bool {
        std.debug.assert(id != 0);
        if (observe_windows_exit) return self.exited_helper.load(.acquire) == id;
        return helperReleased(id);
    }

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
        std.debug.assert(host.len <= HostName.max_len);
        const left_ms = @max(1, deadline.durationFromNow(io).raw.toMilliseconds());
        var lifetime_buf: [lifetime_text_max]u8 = undefined;
        const lifetime = std.fmt.bufPrint(&lifetime_buf, "{d}", .{@min(left_ms, std.math.maxInt(u32))}) catch unreachable;
        self.argv.build(self.command, host, lifetime);

        // From here the helper exists and is owned: every return reaps it.
        var child = try spawnHelper(io, &self.argv, self.environ);
        const id = helperId(&child);
        if (observe_windows_exit) self.exited_helper.store(0, .release);
        defer {
            // Keep the original process object identifiable through kill,
            // then drop the test handle before handle-count checks run.
            const witness = if (observe_windows_exit) win.duplicateForWait(child.id.?) else null;
            terminate(io, &child);
            if (observe_windows_exit) {
                if (witness) |handle| {
                    defer std.os.windows.CloseHandle(handle);
                    if (win.exited(handle)) self.exited_helper.store(id, .release);
                }
            }
        }
        self.last_helper.store(id, .release);
        _ = self.launches.fetchAdd(1, .release);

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

/// Ends and reaps the helper whether or not it already exited, and closes its
/// output pipe. Uncancelable.
fn terminate(io: std.Io, child: *Child) void {
    if (native_os == .windows) return child.kill(io);
    const pid = child.id.?;
    if (native_os == .linux) {
        linux_spawn.reap(pid);
    } else if (comptime native_os.isDarwin()) {
        // An already-exited child still needs its wait even when kill reports ESRCH.
        while (std.posix.errno(std.c.kill(pid, .KILL)) == .INTR) {}
        while (std.posix.errno(std.c.waitpid(pid, null, 0)) == .INTR) {}
    }
    child.stdout.?.close(io);
    child.stdout = null;
    child.id = null;
}

fn helperId(child: *const Child) HelperId {
    if (native_os == .windows) return win.GetProcessId(child.id.?);
    return child.id.?;
}

/// Starts the helper. On success the helper exec'd and the returned child,
/// with its stdout pipe, must be passed to `terminate`. On error no process
/// and no descriptor of the attempt remain.
fn spawnHelper(io: std.Io, argv: *const Argv, environ: std.process.Environ) SpawnError!Child {
    return switch (native_os) {
        .linux => spawnLinux(io, argv.posix(), environ.block.slice.ptr),
        .windows => spawnWindows(io, argv.slices[0..argv.len]),
        else => if (comptime native_os.isDarwin())
            spawnDarwin(argv.posix(), environ.block.slice.ptr)
        else
            error.ResolverUnsupported,
    };
}

fn execError(err: anytype) SpawnError {
    return switch (err) {
        .NOENT, .NOTDIR => error.HelperNotFound,
        .ACCES, .PERM => error.HelperAccessDenied,
        .NOEXEC => error.HelperNotExecutable,
        else => error.HelperSpawnFailed,
    };
}

fn ownedChild(pid: std.posix.pid_t, stdout: std.posix.fd_t) Child {
    return .{
        .id = pid,
        .thread_handle = {},
        .stdin = null,
        .stdout = .{ .handle = stdout, .flags = .{ .nonblocking = false } },
        .stderr = null,
        .request_resource_usage_statistics = false,
    };
}

const linux_spawn = struct {
    const linux = std.os.linux;
    const fd_t = linux.fd_t;

    fn close(fd: fd_t) void {
        _ = linux.close(fd);
    }

    /// Moves `fd` above the standard streams, so that installing them in the
    /// child cannot overwrite it. Closes `fd` on failure.
    fn lift(fd: fd_t) SpawnError!fd_t {
        if (fd > 2) return fd;
        defer close(fd);
        const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
        if (linux.errno(rc) != .SUCCESS) return error.HelperSpawnFailed;
        return @intCast(rc);
    }

    fn pipe() SpawnError![2]fd_t {
        var fds: [2]fd_t = undefined;
        if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return error.HelperSpawnFailed;
        const read_end = lift(fds[0]) catch |err| {
            close(fds[1]);
            return err;
        };
        const write_end = lift(fds[1]) catch |err| {
            close(read_end);
            return err;
        };
        return .{ read_end, write_end };
    }

    fn openNull() SpawnError!fd_t {
        const rc = linux.open("/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return error.HelperSpawnFailed;
        return lift(@intCast(rc));
    }

    /// Kills and reaps `pid`, a child of this process that was not reaped yet.
    fn reap(pid: linux.pid_t) void {
        _ = linux.kill(pid, .KILL);
        var status: i32 = undefined;
        while (linux.errno(linux.wait4(pid, &status, 0, null)) == .INTR) {}
    }

    // The server may have inherited sockets or pipes without FD_CLOEXEC.
    // Set the flag after fork, in the child's private descriptor table. The
    // exec-error pipe remains writable until exec succeeds.
    fn isolateDescriptors() usize {
        const rc = linux.close_range(3, -1, .{ .UNSHARE = false, .CLOEXEC = true });
        switch (linux.errno(rc)) {
            .SUCCESS => return 0,
            .NOSYS, .INVAL, .PERM, .ACCES => {},
            else => return rc,
        }
        return isolateViaProc();
    }

    fn isolateViaProc() usize {
        // Older kernels lack close_range(CLOEXEC). Enumerating the actual
        // table also covers inherited descriptors above a lowered RLIMIT_NOFILE.
        const opened = linux.open("/proc/self/fd", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return opened;
        const dir: fd_t = @intCast(opened);
        defer close(dir);
        var entries: [4096]u8 = undefined;
        while (true) {
            const count = linux.getdents64(dir, &entries, entries.len);
            switch (linux.errno(count)) {
                .SUCCESS => if (count == 0) return 0,
                .INTR => continue,
                else => return count,
            }
            var offset: usize = 0;
            while (offset < count) {
                const entry: *align(1) const linux.dirent64 = @ptrCast(&entries[offset]);
                const start = offset + @offsetOf(linux.dirent64, "name");
                offset += entry.reclen;
                const name = std.mem.sliceTo(entries[start..offset], 0);
                const fd = std.fmt.parseInt(fd_t, name, 10) catch continue;
                if (fd < 3) continue;
                const flagged = linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC);
                if (linux.errno(flagged) != .SUCCESS) return flagged;
            }
        }
    }

    /// Runs in the forked child, which shares no memory with the parent
    /// afterwards: only raw system calls, no allocation, locks or Io.
    fn child(argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8, devnull: fd_t, out: fd_t, report: fd_t) noreturn {
        const empty = linux.sigemptyset();
        _ = linux.sigprocmask(linux.SIG.SETMASK, &empty, null);
        // `dup2` clears close-on-exec on the standard streams only.
        var rc = linux.dup2(devnull, 0);
        if (linux.errno(rc) == .SUCCESS) rc = linux.dup2(out, 1);
        if (linux.errno(rc) == .SUCCESS) rc = linux.dup2(devnull, 2);
        if (linux.errno(rc) == .SUCCESS) rc = isolateDescriptors();
        if (linux.errno(rc) == .SUCCESS) rc = linux.execve(argv[0].?, argv, envp);
        const code: u32 = @backingInt(linux.errno(rc));
        _ = linux.write(report, std.mem.asBytes(&code), @sizeOf(u32));
        linux.exit_group(exit_exec_failed);
    }
};

fn spawnLinux(io: std.Io, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) SpawnError!Child {
    const L = linux_spawn;
    const out = try L.pipe();
    errdefer L.close(out[0]);
    var out_write: ?L.fd_t = out[1];
    defer if (out_write) |fd| L.close(fd);
    const report = try L.pipe();
    defer L.close(report[0]);
    var report_write: ?L.fd_t = report[1];
    defer if (report_write) |fd| L.close(fd);
    const devnull = try L.openNull();
    var devnull_open = true;
    defer if (devnull_open) L.close(devnull);

    const rc = L.linux.fork();
    if (L.linux.errno(rc) != .SUCCESS) return error.HelperSpawnFailed;
    if (rc == 0) L.child(argv, envp, devnull, out[1], report[1]);
    const pid: L.linux.pid_t = @intCast(rc);
    // The child holds its own copies; the report pipe reaches end of file
    // once the exec succeeds or the child exits.
    L.close(out[1]);
    out_write = null;
    L.close(report[1]);
    report_write = null;
    L.close(devnull);
    devnull_open = false;

    var code: [@sizeOf(u32)]u8 = undefined;
    var got: usize = 0;
    const report_file: std.Io.File = .{ .handle = report[0], .flags = .{ .nonblocking = false } };
    while (got < code.len) {
        var vec = [_][]u8{code[got..]};
        got += report_file.readStreaming(io, &vec) catch |err| switch (err) {
            error.EndOfStream => break,
            else => {
                L.reap(pid);
                return if (err == error.Canceled) error.Canceled else error.HelperSpawnFailed;
            },
        };
    }
    if (got == 0) return ownedChild(pid, out[0]);
    L.reap(pid);
    if (got != code.len) return error.HelperSpawnFailed;
    return execError(@as(L.linux.E, @fromBackingInt(@as(u16, @intCast(std.mem.readInt(u32, &code, builtin.cpu.arch.endian()))))));
}

fn spawnDarwin(argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) SpawnError!Child {
    const c = std.c;
    var fds: [2]c.fd_t = undefined;
    if (c.pipe(&fds) != 0) return error.HelperSpawnFailed;
    errdefer _ = c.close(fds[0]);
    defer _ = c.close(fds[1]);
    for (fds) |fd| if (c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC)) != 0) return error.HelperSpawnFailed;

    var actions: c.posix_spawn_file_actions_t = undefined;
    if (c.posix_spawn_file_actions_init(&actions) != 0) return error.HelperSpawnFailed;
    defer _ = c.posix_spawn_file_actions_destroy(&actions);
    var attr: c.posix_spawnattr_t = undefined;
    if (c.posix_spawnattr_init(&attr) != 0) return error.HelperSpawnFailed;
    defer _ = c.posix_spawnattr_destroy(&attr);
    // stdout first, in case the pipe was given descriptor 0 or 2.
    if (c.posix_spawn_file_actions_adddup2(&actions, fds[1], 1) != 0 or
        c.posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", @bitCast(c.O{ .ACCMODE = .RDONLY }), 0) != 0 or
        c.posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", @bitCast(c.O{ .ACCMODE = .WRONLY }), 0) != 0 or
        // Only the three standard streams reach the helper.
        c.posix_spawnattr_setflags(&attr, .{ .CLOEXEC_DEFAULT = true }) != 0)
        return error.HelperSpawnFailed;

    var pid: c.pid_t = undefined;
    const rc = c.posix_spawn(&pid, argv[0].?, &actions, &attr, argv, envp);
    if (rc != 0) return execError(@as(c.E, @fromBackingInt(@as(u16, @intCast(rc)))));
    return ownedChild(pid, fds[0]);
}

fn spawnWindows(io: std.Io, argv: []const []const u8) SpawnError!Child {
    return std.process.spawn(io, .{ .argv = argv, .stdin = .ignore, .stdout = .pipe, .stderr = .ignore }) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        error.FileNotFound => error.HelperNotFound,
        error.AccessDenied => error.HelperAccessDenied,
        error.InvalidExe => error.HelperNotExecutable,
        else => error.HelperSpawnFailed,
    };
}

const win = struct {
    const windows = std.os.windows;
    const synchronize = 0x0010_0000;
    const process_query_limited_information = 0x1000;

    extern "kernel32" fn GetProcessId(process: windows.HANDLE) callconv(.winapi) windows.DWORD;
    extern "kernel32" fn DuplicateHandle(source_process: windows.HANDLE, source: windows.HANDLE, target_process: windows.HANDLE, target: *windows.HANDLE, access: windows.DWORD, inherit: windows.BOOL, options: windows.DWORD) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn OpenProcess(access: windows.DWORD, inherit: windows.BOOL, id: windows.DWORD) callconv(.winapi) ?windows.HANDLE;
    extern "kernel32" fn GetProcessHandleCount(process: windows.HANDLE, count: *windows.DWORD) callconv(.winapi) windows.BOOL;

    fn duplicateForWait(process: windows.HANDLE) ?windows.HANDLE {
        var copy: windows.HANDLE = undefined;
        if (!DuplicateHandle(windows.current_process, process, windows.current_process, &copy, synchronize, .FALSE, 0).toBool()) return null;
        return copy;
    }

    fn exited(handle: windows.HANDLE) bool {
        const now: windows.LARGE_INTEGER = 0;
        return windows.ntdll.NtWaitForSingleObject(handle, .FALSE, &now) == windows.NTSTATUS.WAIT_0;
    }
};

const darwin_wait = struct {
    const P_ALL = 0;
    const P_PID = 1;
    const WNOHANG = 0x01;
    const WEXITED = 0x04;
    const WNOWAIT = 0x20;
    extern "c" fn waitid(idtype: c_int, id: c_uint, info: *std.c.siginfo_t, options: c_int) c_int;
};

/// Test observation of one helper while this process runs, without reaping
/// anything. True once `id` is no longer an unreaped child of this process
/// (POSIX), or Windows reports it has exited. Other processes can retain a
/// reference to an exited Windows process. Parent handle ownership is checked
/// separately across repeated launches.
pub fn helperReleased(id: HelperId) bool {
    std.debug.assert(id != 0);
    switch (native_os) {
        .linux => {
            const linux = std.os.linux;
            var info = std.mem.zeroes(linux.siginfo_t);
            return linux.errno(linux.waitid(.PID, id, &info, linux.W.EXITED | linux.W.NOHANG | linux.W.NOWAIT, null)) == .CHILD;
        },
        .windows => {
            const windows = std.os.windows;
            const handle = win.OpenProcess(win.synchronize | win.process_query_limited_information, .FALSE, id) orelse
                return windows.GetLastError() == .INVALID_PARAMETER;
            defer windows.CloseHandle(handle);
            return win.exited(handle);
        },
        else => {
            var info = std.mem.zeroes(std.c.siginfo_t);
            const rc = darwin_wait.waitid(darwin_wait.P_PID, @intCast(id), &info, darwin_wait.WEXITED | darwin_wait.WNOHANG | darwin_wait.WNOWAIT);
            return rc != 0 and std.posix.errno(rc) == .CHILD;
        },
    }
}

/// Test observation: true while this process has a child that exited and
/// was not reaped. Never true on Windows, which has no such state; a process
/// object kept alive by a leaked handle shows in `openHandleCount` instead.
pub fn unreapedChildExists() bool {
    switch (native_os) {
        .linux => {
            const linux = std.os.linux;
            var info = std.mem.zeroes(linux.siginfo_t);
            const rc = linux.waitid(.ALL, 0, &info, linux.W.EXITED | linux.W.NOHANG | linux.W.NOWAIT, null);
            return linux.errno(rc) == .SUCCESS and info.fields.common.first.piduid.pid != 0;
        },
        .windows => return false,
        else => {
            var info = std.mem.zeroes(std.c.siginfo_t);
            const rc = darwin_wait.waitid(darwin_wait.P_ALL, 0, &info, darwin_wait.WEXITED | darwin_wait.WNOHANG | darwin_wait.WNOWAIT);
            return rc == 0 and info.pid != 0;
        },
    }
}

/// Test observation: open descriptors (POSIX) or handles (Windows) of this process.
pub fn openHandleCount(io: std.Io) !usize {
    if (native_os == .windows) {
        var count: std.os.windows.DWORD = 0;
        if (!win.GetProcessHandleCount(std.os.windows.current_process, &count).toBool()) return error.Unexpected;
        return count;
    }
    var dir = try std.Io.Dir.cwd().openDir(io, if (native_os == .linux) "/proc/self/fd" else "/dev/fd", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    return n;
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

test "malformed, empty, oversized and link-local helper output is rejected" {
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
        "fe80::1\nend\n",
        "127.0.0.1\nfebf::1\nend\n",
        "localhost\nend\n",
        "127.0.0.1\r\nend\n",
        w.buffered(),
    }) |text| try std.testing.expectError(error.MalformedResolverOutput, parseOutput(text));
}

test "scoped and link-local IPv6 addresses are not dialable" {
    try std.testing.expect(dialable(try IpAddress.parse("192.0.2.1", 0)));
    try std.testing.expect(dialable(try IpAddress.parse("2001:db8::1", 0)));
    try std.testing.expect(dialable(try IpAddress.parse("fec0::1", 0)));
    try std.testing.expect(!dialable(try IpAddress.parse("fe80::1", 0)));
    try std.testing.expect(!dialable(try IpAddress.parse("febf::1", 0)));
    var scoped = try IpAddress.parse("2001:db8::1", 0);
    scoped.ip6.interface = .{ .index = 2 };
    try std.testing.expect(!dialable(scoped));
}

test "helper commands are bounded" {
    try validateCommand(&.{ "/proc/self/exe", "__otlp-resolve" });
    try std.testing.expectError(error.InvalidResolverCommand, validateCommand(&.{}));
    try std.testing.expectError(error.InvalidResolverCommand, validateCommand(&.{""}));
    try std.testing.expectError(error.InvalidResolverCommand, validateCommand(&.{"a\x00b"}));
    const many: [command_args_max + 1][]const u8 = @splat("x");
    try std.testing.expectError(error.InvalidResolverCommand, validateCommand(&many));
    const long: [argv_bytes_max - HostName.max_len - lifetime_text_max - 3]u8 = @splat('a');
    try validateCommand(&.{&long});
    try std.testing.expectError(error.InvalidResolverCommand, validateCommand(&.{ &long, "b" }));
}

const resolver_fixture = @import("otlp_test_options").resolver_fixture;

fn testDeadline(io: std.Io, ms: i64) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .raw = .fromMilliseconds(ms), .clock = .awake });
}

test "a resolver helper does not inherit a server descriptor" {
    if (native_os != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const opened = linux.open("/dev/null", .{ .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const original: linux.fd_t = @intCast(opened);
    defer linux_spawn.close(original);
    // F_DUPFD produces an inheritable descriptor. Pick a high number so the
    // runtime opening its own files after exec cannot mask the result.
    const duplicated = linux.fcntl(original, linux.F.DUPFD, 128);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(duplicated));
    const sentinel: linux.fd_t = @intCast(duplicated);
    defer linux_spawn.close(sentinel);
    // Exercise the older-kernel path in a private descriptor table.
    const fork_result = linux.fork();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fork_result));
    if (fork_result == 0) {
        if (linux_spawn.isolateViaProc() != 0) linux.exit(1);
        const flags = linux.fcntl(sentinel, linux.F.GETFD, 0);
        linux.exit(if (flags == linux.FD_CLOEXEC) 0 else 1);
    }
    var status: i32 = undefined;
    while (true) {
        const rc = linux.wait4(@intCast(fork_result), &status, 0, null);
        if (linux.errno(rc) == .INTR) continue;
        try std.testing.expectEqual(fork_result, rc);
        break;
    }
    try std.testing.expectEqual(@as(i32, 0), status);
    var buf: [16]u8 = undefined;
    const arg = try std.fmt.bufPrint(&buf, "{d}", .{sentinel});
    var resolver: Resolver = .{ .command = &.{ resolver_fixture, "closed-fd", arg }, .environ = std.testing.environ };
    const io = std.testing.io;
    const found = try resolver.lookup(io, "collector.test", testDeadline(io, 2_000));
    try std.testing.expectEqual(@as(u8, 1), found.len);
    try std.testing.expectEqual(@as(usize, 0), linux.fcntl(sentinel, linux.F.GETFD, 0));
}

// Windows initializes shared process and IO handles on first use. Measure
// subsequent repetitions against the warmed baseline. POSIX counts include
// the first attempt because the owned spawn path does not initialize a cache.
fn handleBaseline(io: std.Io) !?usize {
    return if (native_os == .windows) null else try openHandleCount(io);
}

fn checkHandleCount(io: std.Io, baseline: *?usize) !void {
    const count = try openHandleCount(io);
    if (baseline.*) |old| try std.testing.expectEqual(old, count) else baseline.* = count;
}

test "helpers that cannot be executed leave no child, zombie or descriptor behind" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Created without execute permission.
    try tmp.dir.writeFile(io, .{ .sub_path = "not-executable", .data = "#!/bin/sh\necho 127.0.0.1\necho end\n" });
    var paths: [3][128]u8 = undefined;
    const missing = try std.fmt.bufPrint(&paths[0], ".zig-cache/tmp/{s}/no-such-helper", .{tmp.sub_path});
    const not_executable = try std.fmt.bufPrint(&paths[1], ".zig-cache/tmp/{s}/not-executable", .{tmp.sub_path});
    const directory = try std.fmt.bufPrint(&paths[2], ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const Case = struct { path: []const u8, err: anyerror };
    const cases = [_]Case{
        .{ .path = missing, .err = error.HelperNotFound },
        .{ .path = not_executable, .err = error.HelperAccessDenied },
        .{ .path = directory, .err = error.HelperAccessDenied },
    };

    var failed_handles = try handleBaseline(io);
    for (0..32) |_| {
        for (cases) |case| {
            var resolver: Resolver = .{ .command = &.{case.path} };
            if (resolver.lookup(io, "collector.test", testDeadline(io, 2_000))) |_| {
                return error.TestUnexpectedResult;
            } else |err| {
                // CreateProcess reports these paths with other errors.
                if (native_os != .windows) try std.testing.expectEqual(case.err, err);
            }
            try std.testing.expectEqual(@as(u32, 0), resolver.launches.load(.acquire));
            try std.testing.expectEqual(@as(HelperId, 0), resolver.last_helper.load(.acquire));
            try std.testing.expect(!unreapedChildExists());
        }
        try checkHandleCount(io, &failed_handles);
    }

    // The same resolver still starts and reaps a working helper afterwards.
    try tmp.dir.writeFile(io, .{ .sub_path = "addresses", .data = "127.0.0.1\nend\n" });
    var addresses_buf: [128]u8 = undefined;
    const addresses = try std.fmt.bufPrint(&addresses_buf, ".zig-cache/tmp/{s}/addresses", .{tmp.sub_path});
    var resolver: Resolver = .{ .command = &.{ resolver_fixture, "file", addresses }, .environ = std.testing.environ };
    var working_handles = try handleBaseline(io);
    for (0..8) |_| {
        resolver.invalidate();
        const found = try resolver.lookup(io, "collector.test", testDeadline(io, 2_000));
        try std.testing.expectEqual(@as(u8, 1), found.len);
        try std.testing.expect(resolver.observedRelease(resolver.last_helper.load(.acquire)));
        try std.testing.expect(!unreapedChildExists());
        try checkHandleCount(io, &working_handles);
    }
    try std.testing.expectEqual(@as(u32, 8), resolver.launches.load(.acquire));
}

fn lookupTask(resolver: *Resolver, io: std.Io, deadline: std.Io.Clock.Timestamp) anyerror!Addresses {
    return resolver.lookup(io, "collector.test", deadline);
}

test "a canceled lookup kills and reaps its running helper" {
    const io = std.testing.io;
    var handles = try handleBaseline(io);
    var resolver: Resolver = .{ .command = &.{ resolver_fixture, "stall" }, .environ = std.testing.environ };
    for (1..4) |round| {
        var task = try io.concurrent(lookupTask, .{ &resolver, io, testDeadline(io, 30_000) });
        var started = false;
        for (0..500) |_| {
            if (resolver.launches.load(.acquire) == round) {
                started = true;
                break;
            }
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        // While the lookup waits for output, the helper is a live child.
        const id = resolver.last_helper.load(.acquire);
        const live = started and !helperReleased(id) and (!observe_windows_exit or !resolver.observedRelease(id));
        try std.testing.expectError(error.Canceled, task.cancel(io));
        try std.testing.expect(live);
        try std.testing.expect(resolver.observedRelease(id));
        try std.testing.expect(!unreapedChildExists());
        try checkHandleCount(io, &handles);
    }
}

test "a helper whose lookup never returns ends itself at its lifetime" {
    const io = std.testing.io;
    var child = try std.process.spawn(io, .{
        .argv = &.{ resolver_fixture, "expire", "collector.test", "150" },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var reaped = false;
    defer if (!reaped) terminate(io, &child);
    const started = std.Io.Clock.awake.now(io);
    var buf: [16]u8 = undefined;
    var vec = [_][]u8{&buf};
    try std.testing.expectError(error.EndOfStream, child.stdout.?.readStreaming(io, &vec));
    const term = try child.wait(io);
    reaped = true;
    const elapsed = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    try std.testing.expectEqual(std.process.Child.Term{ .exited = exit_expired }, term);
    try std.testing.expect(elapsed >= 100 and elapsed < 5_000);
}
