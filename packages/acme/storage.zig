//! storage: Atomic, durable PEM certificate and private key persistence on disk
//! using generation directories, explicit fsync barriers, single atomic pointer
//! swap, bounded buffers, and `secureZero` wiping.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const assert = std.debug.assert;

pub const pem_bytes_max: usize = 32 * 1024;

const current_link_name = "current";
const current_tmp_prefix = "current.tmp-";
const current_marker_name = "current.gen";
const current_marker_tmp_prefix = "current.gen.tmp-";
const save_lock_name = ".save.lock";
const bootstrap_intent = "sluice: first certificate publication pending\n";
const gen_prefix = "gen-";
const gen_name_len: usize = gen_prefix.len + 16;

var atomic_tmp_seq = std.atomic.Value(u32).init(1);
// Only filesystems without advisory locks need this process-local fallback.
// Never hold it across an OS lock attempt on another directory.
var fallback_save_mutex: Io.Mutex = .init;

pub const StorageError = error{
    PayloadTooLarge,
    BufferTooSmall,
    InvalidPath,
};

pub const LoadedCertPair = struct {
    cert_len: usize,
    key_len: usize,
};

pub const ResolvedCertPaths = struct {
    cert_path: []const u8,
    key_path: []const u8,
};

fn isSafeSingleFilename(filename: []const u8, max_len: usize) bool {
    if (filename.len == 0 or filename.len > max_len) return false;
    if (std.mem.eql(u8, filename, ".") or std.mem.eql(u8, filename, "..")) return false;
    for (filename) |c| {
        if (c == '/' or c == '\\' or c == 0) return false;
    }
    return true;
}

fn syncDir(io: Io, dir: Dir) !void {
    if (comptime builtin.os.tag == .windows) return;
    // Re-open with `.iterate = true` so Linux uses O_RDONLY|O_DIRECTORY rather than O_PATH,
    // which cannot be passed to fsync(2).
    var sync_dir = try dir.openDir(io, ".", .{ .iterate = true });
    defer sync_dir.close(io);
    const dir_file: Io.File = .{
        .handle = sync_dir.handle,
        .flags = .{ .nonblocking = false },
    };
    try dir_file.sync(io);
}

fn writeFileDurableWithPermissions(
    io: Io,
    dir: Dir,
    filename: []const u8,
    data: []const u8,
    explicit_permissions: ?Io.File.Permissions,
    exclusive: bool,
) !void {
    if (!isSafeSingleFilename(filename, 136)) return error.InvalidPath;
    if (data.len > pem_bytes_max) return error.PayloadTooLarge;

    var file = try dir.createFile(io, filename, .{
        .truncate = true,
        .exclusive = exclusive,
        .permissions = explicit_permissions orelse .default_file,
    });
    var closed = false;
    errdefer {
        if (!closed) file.close(io);
        dir.deleteFile(io, filename) catch {};
    }

    if (comptime builtin.os.tag != .windows) {
        if (explicit_permissions) |perms| {
            try file.setPermissions(io, perms);
        }
    }
    try file.writeStreamingAll(io, data);
    try file.sync(io);
    file.close(io);
    closed = true;
}

fn writeFileAtomicWithPermissions(
    io: Io,
    dir: Dir,
    filename: []const u8,
    data: []const u8,
    explicit_permissions: ?Io.File.Permissions,
) !void {
    if (!isSafeSingleFilename(filename, 120)) return error.InvalidPath;
    if (data.len > pem_bytes_max) return error.PayloadTooLarge;

    var tmp_name_buf: [140]u8 = undefined;
    var tmp_name: []const u8 = "";
    var wrote = false;
    for (0..16) |_| {
        const seq = atomic_tmp_seq.fetchAdd(1, .monotonic);
        tmp_name = std.fmt.bufPrint(&tmp_name_buf, "{s}.tmp-{x:0>8}", .{ filename, seq }) catch return error.InvalidPath;
        writeFileDurableWithPermissions(io, dir, tmp_name, data, explicit_permissions, true) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        wrote = true;
        break;
    }
    if (!wrote) return error.PathAlreadyExists;
    errdefer dir.deleteFile(io, tmp_name) catch {};

    try dir.rename(tmp_name, dir, filename, io);
    try syncDir(io, dir);
}

fn parseGenSeq(name: []const u8) ?u64 {
    if (name.len != gen_name_len) return null;
    if (!std.mem.startsWith(u8, name, gen_prefix)) return null;
    const hex_part = name[gen_prefix.len..];
    for (hex_part) |c| {
        const is_lower_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!is_lower_hex) return null;
    }
    return std.fmt.parseInt(u64, hex_part, 16) catch null;
}

fn formatGenName(seq: u64, out: *[gen_name_len]u8) []const u8 {
    return std.fmt.bufPrint(out, "gen-{x:0>16}", .{seq}) catch unreachable;
}

fn readOpenFileAll(io: Io, file: Io.File, out: []u8) !usize {
    var total: usize = 0;
    while (total < out.len) {
        const n = file.readStreaming(io, &.{out[total..]}) catch |err| switch (err) {
            error.EndOfStream => return total,
            else => return err,
        };
        if (n == 0) return total;
        total += n;
    }
    var extra: [1]u8 = undefined;
    const more = file.readStreaming(io, &.{&extra}) catch |err| switch (err) {
        error.EndOfStream => return total,
        else => return err,
    };
    if (more > 0) return error.BufferTooSmall;
    return total;
}

fn readActiveGenName(io: Io, dir: Dir, out: *[64]u8) !?[]const u8 {
    if (comptime builtin.os.tag == .windows) {
        var marker_file = dir.openFile(io, current_marker_name, .{}) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        defer marker_file.close(io);
        const n = readOpenFileAll(io, marker_file, out) catch |err| switch (err) {
            error.BufferTooSmall => return error.InvalidPath,
            else => return err,
        };
        const trimmed = std.mem.trim(u8, out[0..n], " \t\r\n");
        if (parseGenSeq(trimmed) == null) return error.InvalidPath;
        return trimmed;
    } else {
        const n = dir.readLink(io, current_link_name, out) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return error.InvalidPath,
        };
        const target = out[0..n];
        if (parseGenSeq(target) == null) return error.InvalidPath;
        return target;
    }
}

fn scanMaxExistingGenSeq(io: Io, dir: Dir, publication: Publication) u64 {
    var iter_dir = dir.openDir(io, ".", .{ .iterate = true }) catch return 0;
    defer iter_dir.close(io);
    var it = iter_dir.iterateAssumeFirstIteration();
    // A failed swap can leave only its temporary pointer. Skip that sequence,
    // but let unexpected entries such as directories fail publication.
    const marker = publication == .bootstrap or builtin.os.tag == .windows;
    const tmp_prefix: []const u8 = if (marker) current_marker_tmp_prefix else current_tmp_prefix;
    const tmp_kind: Io.File.Kind = if (marker) .file else .sym_link;
    var max_seq: u64 = 0;
    while (it.next(io) catch null) |entry| {
        if (parseGenSeq(entry.name)) |seq| {
            max_seq = @max(max_seq, seq);
            continue;
        }
        if (publication == .repair or !std.mem.startsWith(u8, entry.name, tmp_prefix)) continue;
        const seq = parseGenSeq(entry.name[tmp_prefix.len..]) orelse continue;
        const kind = if (entry.kind == .unknown)
            (iter_dir.statFile(io, entry.name, .{ .follow_symlinks = false }) catch continue).kind
        else
            entry.kind;
        if (kind == tmp_kind) max_seq = @max(max_seq, seq);
    }
    return max_seq;
}

fn pruneStaleGenerations(io: Io, dir: Dir, keep_current: []const u8, keep_previous: ?[]const u8) void {
    const keep_seq = parseGenSeq(keep_current) orelse return;

    // Drain up to 8 bounded batches of 16 stale entries (128 total) with sequence < keep_seq
    // so concurrent higher-numbered writers are never touched and directory iteration is not mutated in place.
    var stale_names: [16][64]u8 = undefined;
    var stale_lens: [16]usize = @splat(0);
    var stale_is_dir: [16]bool = @splat(false);

    for (0..8) |_| {
        var stale_count: usize = 0;
        {
            var iter_dir = dir.openDir(io, ".", .{ .iterate = true }) catch return;
            defer iter_dir.close(io);
            var it = iter_dir.iterateAssumeFirstIteration();
            while (it.next(io) catch null) |entry| {
                if (stale_count >= stale_names.len) break;
                if (parseGenSeq(entry.name)) |seq| {
                    if (seq >= keep_seq) continue;
                    if (keep_previous) |prev| {
                        if (std.mem.eql(u8, entry.name, prev)) continue;
                    }
                    @memcpy(stale_names[stale_count][0..entry.name.len], entry.name);
                    stale_lens[stale_count] = entry.name.len;
                    stale_is_dir[stale_count] = true;
                    stale_count += 1;
                } else if (std.mem.startsWith(u8, entry.name, current_tmp_prefix) or
                    std.mem.startsWith(u8, entry.name, current_marker_tmp_prefix))
                {
                    if (entry.name.len <= 64) {
                        const prefix_len = if (std.mem.startsWith(u8, entry.name, current_marker_tmp_prefix))
                            current_marker_tmp_prefix.len
                        else
                            current_tmp_prefix.len;
                        const suffix = entry.name[prefix_len..];
                        if (parseGenSeq(suffix)) |tmp_seq| {
                            if (tmp_seq >= keep_seq) continue;
                        }
                        @memcpy(stale_names[stale_count][0..entry.name.len], entry.name);
                        stale_lens[stale_count] = entry.name.len;
                        stale_is_dir[stale_count] = false;
                        stale_count += 1;
                    }
                }
            }
        }
        if (stale_count == 0) break;
        for (0..stale_count) |i| {
            const name = stale_names[i][0..stale_lens[i]];
            if (stale_is_dir[i]) {
                dir.deleteTree(io, name) catch {};
            } else {
                dir.deleteFile(io, name) catch {};
            }
        }
        if (stale_count < stale_names.len) break;
    }
}

/// Atomically writes `data` to `filename` inside `dir` by writing a unique
/// `<filename>.tmp-<seq>` with exclusive creation, fsyncing the file, renaming
/// it into place, and fsyncing `dir` so concurrent readers and writers never
/// observe or publish partial files.
pub fn writeFileAtomic(io: Io, dir: Dir, filename: []const u8, data: []const u8) !void {
    return writeFileAtomicWithPermissions(io, dir, filename, data, null);
}

/// Atomically writes sensitive private key material with owner-only (`0600`)
/// permissions on POSIX platforms.
pub fn writeKeyFileAtomic(io: Io, dir: Dir, filename: []const u8, data: []const u8) !void {
    const perms: ?Io.File.Permissions = if (comptime builtin.os.tag == .windows)
        null
    else
        .fromMode(0o600);
    return writeFileAtomicWithPermissions(io, dir, filename, data, perms);
}

/// Serialize first-use account creation with other publishers in this directory.
pub fn loadOrCreateAccountKey(io: Io, dir: Dir) !@import("jws.zig").AccountKey {
    const account = @import("account_key.zig");
    const name = "account.pem";
    const guard = try SaveLock.acquire(io, dir);
    defer guard.release(io);
    var loaded = account.loadFile(io, dir, name) catch |err| {
        if (err != error.FileNotFound) return err;
        var key = @import("jws.zig").AccountKey.generate(io);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        var buf: [account.sec1_pem_bytes_max]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        try writeKeyFileAtomic(io, dir, name, try account.encodeSec1Pem(&key, &buf));
        return key;
    };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&loaded));
    // A previous attempt may have renamed the key but failed its directory sync.
    try syncDir(io, dir);
    return loaded;
}

/// Atomically and durably persists a certificate chain and private key PEM pair
/// into `dir`. Serializes writers via an exclusive lock on that directory's
/// `.save.lock` across generation allocation, pointer swap, and pruning; writes
/// both files into a fresh generation directory; fsyncs both files, the generation
/// directory, and the parent directory; then publishes the pair via a single atomic
/// pointer swap (`current` symlink on POSIX, `current.gen` marker on Windows)
/// followed by a parent directory fsync so readers never observe a torn or
/// mismatched cert/key pair. Retains the immediate previous generation (`N-1`) and
/// prunes older generations (`< N` excluding `N-1`).
pub fn saveCertPairAtomic(
    io: Io,
    dir: Dir,
    cert_pem: []const u8,
    key_pem: []const u8,
) !void {
    const pair = try savePair(io, dir, cert_pem, key_pem, .repair, null);
    if (pair.sync_error) |err| return err;
}

pub const PublishedPair = struct {
    /// The pointer moved, but crash durability could not be confirmed.
    sync_error: ?(Dir.OpenError || Io.File.SyncError) = null,
    rollback: ?Rollback = null,
};

/// A renewal may expire while its pointer is being synced. Retain the previous
/// generation and restore it only if this publication still owns the pointer.
pub const Rollback = struct {
    published: u64,
    inode: Io.File.INode,
    previous: ?u64,

    /// A busy publisher returns WouldBlock so shutdown need not wait for it.
    /// A superseded publication is a successful no-op, even on a later retry.
    pub fn restore(self: Rollback, io: Io, dir: Dir) !void {
        const guard = try SaveLock.acquireMode(io, dir, .try_once);
        defer guard.release(io);
        var name_buf: [64]u8 = undefined;
        const active = try readActiveGenName(io, dir, &name_buf) orelse return;
        if (parseGenSeq(active).? != self.published) return;
        const current = try dir.statFile(io, active, .{ .follow_symlinks = false });
        if (current.kind != .directory or current.inode != self.inode) return;
        if (self.previous) |seq| {
            var prev_buf: [gen_name_len]u8 = undefined;
            const previous = formatGenName(seq, &prev_buf);
            const prior = try dir.statFile(io, previous, .{ .follow_symlinks = false });
            if (prior.kind != .directory) return error.InvalidPath;
            try swapPointer(io, dir, previous, .renew, null);
        } else {
            // A legacy root pair had no pointer. Never delete either pair.
            try dir.deleteFile(io, if (builtin.os.tag == .windows) current_marker_name else current_link_name);
        }
        try syncDir(io, dir);
    }
};

/// Refuse a malformed active pointer. After publication a sync error is
/// reported in the result so the caller can complete the in-memory swap.
pub fn publishCertPair(io: Io, dir: Dir, cert_pem: []const u8, key_pem: []const u8) !PublishedPair {
    return savePair(io, dir, cert_pem, key_pem, .renew, null);
}

/// Check validity after waiting for the lock and syncing the staged generation.
pub fn publishCertPairBefore(io: Io, dir: Dir, cert_pem: []const u8, key_pem: []const u8, expires: i64) !PublishedPair {
    return savePair(io, dir, cert_pem, key_pem, .renew, expires);
}

fn savePair(io: Io, dir: Dir, cert_pem: []const u8, key_pem: []const u8, mode: Publication, expires: ?i64) !PublishedPair {
    if (cert_pem.len > pem_bytes_max or key_pem.len > pem_bytes_max) {
        return error.PayloadTooLarge;
    }

    const guard = try SaveLock.acquire(io, dir);
    defer guard.release(io);
    return publishGeneration(io, dir, cert_pem, key_pem, mode, expires);
}

const SaveLock = struct {
    file: Io.File,
    locked: bool,

    const Mode = enum { wait, try_once };

    fn acquire(io: Io, dir: Dir) !SaveLock {
        return acquireMode(io, dir, .wait);
    }

    fn lockFile(file: Io.File, io: Io, mode: Mode) !bool {
        if (mode == .try_once) return file.tryLock(io, .exclusive);
        try file.lock(io, .exclusive);
        return true;
    }

    fn acquireMode(io: Io, dir: Dir, mode: Mode) !SaveLock {
        // Each publisher opens its own handle. flock and NtLockFile exclude
        // competing opens, including aliases and writers in the same process.
        const file = try dir.createFile(io, save_lock_name, .{ .read = true, .truncate = false, .permissions = .default_file });
        errdefer file.close(io);
        const acquired = lockFile(file, io, mode) catch |err| switch (err) {
            error.FileLocksUnsupported => {
                switch (mode) {
                    .wait => try fallback_save_mutex.lock(io),
                    .try_once => if (!fallback_save_mutex.tryLock()) return error.WouldBlock,
                }
                return .{ .file = file, .locked = false };
            },
            else => return err,
        };
        if (!acquired) return error.WouldBlock;
        return .{ .file = file, .locked = true };
    }

    fn bootstrapPending(self: SaveLock, io: Io) !bool {
        var buf: [bootstrap_intent.len + 1]u8 = undefined;
        const len = try self.file.readPositionalAll(io, &buf, 0);
        if (len == bootstrap_intent.len and std.mem.eql(u8, buf[0..len], bootstrap_intent)) return true;
        // An interrupted journal write precedes any generation-directory write.
        if (!std.mem.startsWith(u8, bootstrap_intent, buf[0..len])) return error.InvalidPath;
        return false;
    }

    fn finishBootstrap(self: SaveLock, io: Io) !void {
        try self.file.setLength(io, 0);
        try self.file.sync(io);
    }

    fn release(self: SaveLock, io: Io) void {
        if (self.locked) self.file.unlock(io);
        self.file.close(io);
        if (!self.locked) fallback_save_mutex.unlock(io);
    }
};

const DirectoryContents = struct {
    data: bool = false,
    generation: bool = false,
    save_lock: bool = false,

    fn canBootstrap(self: DirectoryContents, pending: bool) bool {
        return !self.data and (!self.generation or pending);
    }

    fn record(self: *DirectoryContents, io: Io, dir: Dir, name: []const u8, reported: Io.File.Kind) !void {
        const lock = std.mem.eql(u8, name, save_lock_name);
        const gen = parseGenSeq(name) != null;
        const marker = builtin.os.tag == .windows and std.mem.startsWith(u8, name, current_marker_tmp_prefix) and
            parseGenSeq(name[current_marker_tmp_prefix.len..]) != null;
        if (lock or gen or marker) {
            const kind = if (reported == .unknown)
                (try dir.statFile(io, name, .{ .follow_symlinks = false })).kind
            else
                reported;
            if (lock and kind == .file) {
                self.save_lock = true;
                return;
            }
            if ((gen and kind == .directory) or (marker and kind == .file)) {
                self.generation = true;
                return;
            }
        }
        self.data = true;
    }
};

fn directoryContents(io: Io, dir: Dir) !DirectoryContents {
    var reader = try dir.openDir(io, ".", .{ .iterate = true });
    defer reader.close(io);
    var iter = reader.iterateAssumeFirstIteration();
    var result: DirectoryContents = .{};
    while (try iter.next(io)) |entry| {
        try result.record(io, reader, entry.name, entry.kind);
        if (result.data and result.save_lock) break;
    }
    return result;
}

// Ordinary loads need no writable descriptor. Only an unfinished publication
// with a live generation pointer needs to take the writer lock to clear intent.
fn publishedBootstrapPending(io: Io, dir: Dir) !bool {
    const st = dir.statFile(io, save_lock_name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    if (st.kind != .file or st.size != bootstrap_intent.len) return false;
    var name: [64]u8 = undefined;
    if (try readActiveGenName(io, dir, &name) == null) return false;
    var file = try dir.openFile(io, save_lock_name, .{ .follow_symlinks = false, .lock = .shared });
    defer file.close(io);
    var buf: [bootstrap_intent.len]u8 = undefined;
    return try file.readPositionalAll(io, &buf, 0) == buf.len and std.mem.eql(u8, &buf, bootstrap_intent);
}

/// Returns true when an existing pair was loaded. Bootstrap is serialized with
/// other generation publishers, and only an empty directory can invoke generate.
pub fn loadOrCreateCertPair(
    io: Io,
    dir: Dir,
    cert: *[pem_bytes_max]u8,
    key: *[pem_bytes_max]u8,
    comptime generate: fn (*[pem_bytes_max]u8, *[pem_bytes_max]u8) anyerror!LoadedCertPair,
) !bool {
    if (loadCertPair(io, dir, cert, key)) |_| {
        if (!try publishedBootstrapPending(io, dir)) return true;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    // Leave an operator's partial directory untouched, including its entries.
    const initial = try directoryContents(io, dir);
    if ((initial.data or initial.generation) and !initial.save_lock) return error.FileNotFound;
    const guard = try SaveLock.acquire(io, dir);
    defer guard.release(io);
    // A concurrent publisher may have completed between the first read and lock.
    if (loadCertPair(io, dir, cert, key)) |_| {
        const pending = guard.bootstrapPending(io) catch |err| switch (err) {
            error.InvalidPath => false, // Leave an unrelated lock file alone.
            else => return err,
        };
        var name: [64]u8 = undefined;
        if (pending and (try readActiveGenName(io, dir, &name)) != null) {
            if (!guard.locked) return error.FileLocksUnsupported;
            try syncDir(io, dir);
            try guard.finishBootstrap(io);
        }
        return true;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    if (!guard.locked) return error.FileLocksUnsupported;
    const pending = try guard.bootstrapPending(io);
    if (!(try directoryContents(io, dir)).canBootstrap(pending)) return error.FileNotFound;
    const pair = try generate(cert, key);
    if (pair.cert_len > cert.len or pair.key_len > key.len) return error.PayloadTooLarge;
    // An operator may have provisioned legacy files while the key was generated.
    if (!(try directoryContents(io, dir)).canBootstrap(pending)) {
        _ = try loadCertPair(io, dir, cert, key);
        return true;
    }
    // Persist intent before the first generation appears. Following a crash we
    // allocate a fresh sequence, leaving unfinished files intact. An unmarked
    // operator generation is never mistaken for one of our unfinished writes.
    if (!pending) try guard.file.writePositionalAll(io, bootstrap_intent, 0);
    try guard.file.sync(io);
    try syncDir(io, dir);
    const published = try publishGeneration(io, dir, cert[0..pair.cert_len], key[0..pair.key_len], .bootstrap, null);
    if (published.sync_error) |err| return err;
    try guard.finishBootstrap(io);
    return false;
}

const Publication = enum { bootstrap, renew, repair };

fn checkExpiry(io: Io, expires: ?i64) !void {
    if (expires) |limit| {
        if (Io.Clock.real.now(io).toSeconds() >= limit) return error.CertificateExpired;
    }
}

fn publishGeneration(io: Io, dir: Dir, cert_pem: []const u8, key_pem: []const u8, publication: Publication, expires: ?i64) !PublishedPair {
    var prev_buf: [64]u8 = undefined;
    const prev_gen: ?[]const u8 = if (publication == .bootstrap) null else readActiveGenName(io, dir, &prev_buf) catch |err| blk: {
        if (err == error.InvalidPath and publication == .repair) {
            // If `current` was corrupted into a non-symlink or invalid target (e.g. `cp -rL`),
            // remove the broken entry so saveCertPairAtomic can self-heal.
            if (comptime builtin.os.tag == .windows) {
                dir.deleteFile(io, current_marker_name) catch {};
            } else {
                dir.deleteFile(io, current_link_name) catch {
                    dir.deleteDir(io, current_link_name) catch return error.InvalidPath;
                };
            }
            break :blk null;
        }
        return err;
    };

    const prev_seq: u64 = if (prev_gen) |name| (parseGenSeq(name) orelse 0) else 0;
    const scanned_max = scanMaxExistingGenSeq(io, dir, publication);
    const base_seq: u64 = @max(prev_seq, scanned_max);

    const gen_dir_perms: Dir.Permissions = if (comptime builtin.os.tag == .windows)
        .default_dir
    else
        .fromMode(0o700);

    var gen_buf: [gen_name_len]u8 = undefined;
    var gen_name: []const u8 = "";
    var created = false;
    for (1..17) |offset| {
        const candidate_seq = base_seq +% @as(u64, @intCast(offset));
        const seq = if (candidate_seq == 0) @as(u64, 1) else candidate_seq;
        const candidate = formatGenName(seq, &gen_buf);
        dir.createDir(io, candidate, gen_dir_perms) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        gen_name = candidate;
        created = true;
        break;
    }
    if (!created) return error.PathAlreadyExists;

    var committed = false;
    errdefer if (!committed) {
        dir.deleteTree(io, gen_name) catch {};
    };

    const key_perms: ?Io.File.Permissions = if (comptime builtin.os.tag == .windows)
        null
    else
        .fromMode(0o600);

    var result: PublishedPair = .{};
    {
        var gen_dir = try dir.openDir(io, gen_name, .{});
        defer gen_dir.close(io);

        if (publication == .renew) result.rollback = .{
            .published = parseGenSeq(gen_name).?,
            .inode = (try gen_dir.stat(io)).inode,
            .previous = if (prev_gen != null) prev_seq else null,
        };
        try writeFileDurableWithPermissions(io, gen_dir, "fullchain.pem", cert_pem, null, true);
        try writeFileDurableWithPermissions(io, gen_dir, "privkey.pem", key_pem, key_perms, true);
        try syncDir(io, gen_dir);
    }

    // Ensure the new generation directory entry is durable in `dir` before swapping `current`.
    try syncDir(io, dir);
    try swapPointer(io, dir, gen_name, publication, expires);
    committed = true;
    // After the rename, even a sync failure must retain the rollback token.
    syncDir(io, dir) catch |err| {
        result.sync_error = err;
        return result;
    };
    if (publication != .bootstrap) pruneStaleGenerations(io, dir, gen_name, prev_gen);
    return result;
}

/// The pointer swap must be the last fallible operation. The caller owns
/// post-commit directory sync and decides how to report durability failures.
fn swapPointer(io: Io, dir: Dir, gen_name: []const u8, publication: Publication, expires: ?i64) !void {
    if (comptime builtin.os.tag == .windows) {
        var tmp_marker_buf: [current_marker_tmp_prefix.len + gen_name_len]u8 = undefined;
        const tmp_marker = std.fmt.bufPrint(&tmp_marker_buf, "{s}{s}", .{ current_marker_tmp_prefix, gen_name }) catch unreachable;
        if (publication == .repair) dir.deleteFile(io, tmp_marker) catch {};
        try writeFileDurableWithPermissions(io, dir, tmp_marker, gen_name, null, true);
        errdefer dir.deleteFile(io, tmp_marker) catch {};
        try checkExpiry(io, expires);
        if (publication == .bootstrap) {
            try dir.renamePreserve(tmp_marker, dir, current_marker_name, io);
        } else {
            try dir.rename(tmp_marker, dir, current_marker_name, io);
        }
    } else if (publication == .bootstrap) {
        // The first publisher must never replace an operator's current entry.
        try dir.symLink(io, gen_name, current_link_name, .{ .is_directory = true });
    } else {
        var tmp_link_buf: [current_tmp_prefix.len + gen_name_len]u8 = undefined;
        const tmp_link_name = std.fmt.bufPrint(&tmp_link_buf, "{s}{s}", .{ current_tmp_prefix, gen_name }) catch unreachable;
        if (publication == .repair) dir.deleteFile(io, tmp_link_name) catch {};
        try dir.symLink(io, gen_name, tmp_link_name, .{ .is_directory = true });
        errdefer dir.deleteFile(io, tmp_link_name) catch {};
        try checkExpiry(io, expires);
        try dir.rename(tmp_link_name, dir, current_link_name, io);
    }
}

fn openPemFile(io: Io, dir: Dir, filename: [:0]const u8) !Io.File {
    switch (builtin.os.tag) {
        .linux, .macos, .freebsd, .netbsd, .openbsd, .dragonfly, .illumos => {
            // Opening a FIFO must not wait for a writer before the caller can check its kind.
            const fd = try std.posix.openatZ(dir.handle, filename, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NONBLOCK = true, .NOCTTY = true }, 0);
            return .{ .handle = fd, .flags = .{ .nonblocking = true } };
        },
        else => return dir.openFile(io, filename, .{}),
    }
}

fn loadCertPairFromDir(
    io: Io,
    dir: Dir,
    out_cert: []u8,
    out_key: []u8,
) !LoadedCertPair {
    var cert_file = try openPemFile(io, dir, "fullchain.pem");
    defer cert_file.close(io);
    if ((try cert_file.stat(io)).kind != .file) return error.InvalidCertFile;
    const cert_len = try readOpenFileAll(io, cert_file, out_cert);

    var key_file = try openPemFile(io, dir, "privkey.pem");
    defer key_file.close(io);

    const st = try key_file.stat(io);
    if (st.kind != .file) return error.InvalidKeyFile;
    try checkPrivateKeyPermissions(st);
    const key_len = try readOpenFileAll(io, key_file, out_key);
    return .{ .cert_len = cert_len, .key_len = key_len };
}

fn checkPrivateKeyPermissions(st: Io.File.Stat) !void {
    if (comptime builtin.os.tag != .windows) {
        // Owner-managed keys may be read-only or readable by a service group.
        // Reject executable keys, group writes and all access by other users.
        if (st.permissions.toMode() & 0o137 != 0) return error.UnsafePrivateKeyPermissions;
    }
}

/// Provisioned trust anchors and server chains may be world-readable, but only
/// their owner may change them. On Windows these files carry no POSIX mode;
/// access is governed by the ACLs of the file and its directory.
fn checkCertificatePermissions(st: Io.File.Stat) !void {
    if (comptime builtin.os.tag != .windows) {
        if (st.permissions.toMode() & 0o022 != 0) return error.UnsafeCertificatePermissions;
    }
}

pub const ProvisionedPem = enum { certificate, private_key };

/// Reads one operator-provisioned PEM file without creating or modifying
/// anything in `dir`. Special files are rejected before any read. Certificates
/// must not be writable by group or other users, and private keys follow the
/// `loadCertPair` permission policy. Returns `error.BufferTooSmall` if the file
/// is larger than `out`.
pub fn readProvisionedPem(io: Io, dir: Dir, filename: [:0]const u8, kind: ProvisionedPem, out: []u8) ![]u8 {
    return readProvisionedFile(io, dir, filename, kind, out, null);
}

/// What identifies one provisioned file across a read: a replacement by
/// rename changes the inode, and a rewrite in place changes size or times.
const FileIdentity = struct {
    inode: Io.File.INode,
    size: u64,
    mtime: i96,
    ctime: i96,

    fn of(st: Io.File.Stat) FileIdentity {
        return .{ .inode = st.inode, .size = st.size, .mtime = st.mtime.nanoseconds, .ctime = st.ctime.nanoseconds };
    }

    fn eql(a: FileIdentity, b: FileIdentity) bool {
        return a.inode == b.inode and a.size == b.size and a.mtime == b.mtime and a.ctime == b.ctime;
    }
};

/// Reads `filename` and, when `expected` is set, returns `error.MemberChanged`
/// if the opened file is not that file or changed while it was read.
fn readProvisionedFile(io: Io, dir: Dir, filename: [:0]const u8, kind: ProvisionedPem, out: []u8, expected: ?FileIdentity) ![]u8 {
    var file = try openPemFile(io, dir, filename);
    defer file.close(io);
    const st = try file.stat(io);
    if (expected) |identity| {
        if (!identity.eql(.of(st))) return error.MemberChanged;
    }
    try checkProvisionedPermissions(st, kind);
    const bytes = out[0..try readOpenFileAll(io, file, out)];
    if (expected) |identity| {
        if (!identity.eql(.of(try file.stat(io)))) return error.MemberChanged;
    }
    return bytes;
}

fn checkProvisionedPermissions(st: Io.File.Stat, kind: ProvisionedPem) !void {
    switch (kind) {
        .certificate => {
            if (st.kind != .file) return error.InvalidCertFile;
            try checkCertificatePermissions(st);
        },
        .private_key => {
            if (st.kind != .file) return error.InvalidKeyFile;
            try checkPrivateKeyPermissions(st);
        },
    }
}

/// One file of an operator-provisioned set, read into a caller-owned buffer.
pub const ProvisionedMember = struct {
    name: [:0]const u8,
    kind: ProvisionedPem,
    out: []u8,
    /// The bytes read, borrowing `out`, after `ProvisionedSet.read` succeeds.
    bytes: []u8 = &.{},
};

/// Reads every member of an operator-provisioned directory as one coherent
/// snapshot without creating or modifying anything. The directory named by
/// `dir_path` is pinned, following symbolic links, and every member is
/// read through that handle. Each member is resolved by name before and after
/// the whole set is read; together with the opened file, its inode, size and
/// change times must match. A second lookup through the configured directory
/// checks each member's contents and permissions across filesystem boundaries.
/// A changed set is read again, at most `attempts_max` times, and then refused with `error.ProvisionedSetChanged`.
///
/// This detects an atomic swap of `dir_path` itself (a renamed directory or a
/// replaced symbolic link), a swap of a symbolic link that members resolve
/// through, and a member replaced or rewritten during the read. Independent
/// files carry no shared generation, so a set whose members are replaced one
/// at a time between reads is indistinguishable from a complete new set:
/// operators must publish a complete staged directory atomically, or finish
/// installing every member before requesting a reload.
pub const ProvisionedSet = struct {
    members: []ProvisionedMember,
    /// Name of the member whose read failed, for diagnostics.
    failed: ?[:0]const u8 = null,
    /// Reads started by the last call to `read`.
    attempts: u8 = 0,
    /// Called after each member is read, so tests can publish a new set
    /// partway through a read.
    after_member_read: ?*const fn (context: ?*anyopaque, attempt: u8, member: usize) void = null,
    context: ?*anyopaque = null,

    pub const attempts_max: u8 = 4;
    pub const members_max: usize = 8;

    pub fn read(self: *ProvisionedSet, io: Io, parent: Dir, dir_path: []const u8) !void {
        assert(self.members.len > 0 and self.members.len <= members_max);
        self.failed = null;
        self.attempts = 0;
        while (self.attempts < attempts_max) {
            self.attempts += 1;
            if (try self.readOnce(io, parent, dir_path)) return;
        }
        for (self.members) |*member| member.bytes = &.{};
        return error.ProvisionedSetChanged;
    }

    /// Returns false when the set changed and should be read again.
    fn readOnce(self: *ProvisionedSet, io: Io, parent: Dir, dir_path: []const u8) !bool {
        var dir = try parent.openDir(io, dir_path, .{});
        defer dir.close(io);
        const pinned = FileIdentity.of(try dir.stat(io));

        var before: [members_max]FileIdentity = undefined;
        for (self.members, before[0..self.members.len]) |member, *identity| {
            identity.* = .of(dir.statFile(io, member.name, .{}) catch |err| {
                self.failed = member.name;
                return err;
            });
        }
        for (self.members, before[0..self.members.len], 0..) |*member, identity, index| {
            member.bytes = readProvisionedFile(io, dir, member.name, member.kind, member.out, identity) catch |err| switch (err) {
                error.MemberChanged, error.FileNotFound => return false,
                else => {
                    self.failed = member.name;
                    return err;
                },
            };
            if (self.after_member_read) |hook| hook(self.context, self.attempts, index);
        }
        var current = parent.openDir(io, dir_path, .{}) catch return false;
        defer current.close(io);
        if (!pinned.eql(.of(try current.stat(io)))) return false;
        for (self.members, before[0..self.members.len]) |member, identity| {
            var file = openPemFile(io, current, member.name) catch return false;
            defer file.close(io);
            const st = try file.stat(io);
            if (!identity.eql(.of(st)) or st.size != member.bytes.len) return false;
            try checkProvisionedPermissions(st, member.kind);
            if (!try fileMatches(io, file, member.bytes)) return false;
        }
        for (self.members, before[0..self.members.len]) |member, identity| {
            const after = current.statFile(io, member.name, .{}) catch return false;
            if (!identity.eql(.of(after))) return false;
        }
        return pinned.eql(.of(parent.statFile(io, dir_path, .{}) catch return false));
    }
};

/// Inode numbers are local to a filesystem. Compare the reopened file's
/// contents as well, using bounded scratch even for a large certificate chain.
fn fileMatches(io: Io, file: Io.File, expected: []const u8) !bool {
    var scratch: [2048]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var offset: usize = 0;
    while (offset < expected.len) {
        const part = scratch[0..@min(scratch.len, expected.len - offset)];
        if (try file.readPositionalAll(io, part, offset) != part.len) return false;
        if (!std.mem.eql(u8, part, expected[offset..][0..part.len])) return false;
        offset += part.len;
    }
    return true;
}

/// Loads `fullchain.pem` and `privkey.pem` from the active generation directory
/// (falling back to legacy root files only when no generation pointer exists)
/// into caller-owned fixed buffers. POSIX keys may grant read access to their
/// group and must exclude other users. Returns `error.BufferTooSmall` if
/// either output buffer is smaller than the stored PEM payload.
pub fn loadCertPair(
    io: Io,
    dir: Dir,
    out_cert: []u8,
    out_key: []u8,
) !LoadedCertPair {
    const max_attempts: u8 = 4;
    var attempt: u8 = 0;
    while (attempt < max_attempts) : (attempt += 1) {
        var gen_buf: [64]u8 = undefined;
        if (try readActiveGenName(io, dir, &gen_buf)) |gen_name| {
            var gen_dir = dir.openDir(io, gen_name, .{}) catch |err| switch (err) {
                error.FileNotFound => {
                    if (attempt + 1 < max_attempts) continue;
                    return error.FileNotFound;
                },
                else => return err,
            };
            defer gen_dir.close(io);
            return loadCertPairFromDir(io, gen_dir, out_cert, out_key) catch |err| switch (err) {
                error.FileNotFound => {
                    if (attempt + 1 < max_attempts) continue;
                    return error.FileNotFound;
                },
                else => return err,
            };
        }
        return loadCertPairFromDir(io, dir, out_cert, out_key);
    }
    return error.FileNotFound;
}

/// Snapshots the active generation directory name (`gen-<seq>`) in a single atomic read
/// on both POSIX (`current` symlink) and Windows (`current.gen` marker) and formats
/// matched `{cert_dir_path}/{gen_name}/fullchain.pem` and `{cert_dir_path}/{gen_name}/privkey.pem`
/// paths into `out_cert_path` and `out_key_path` (falling back to legacy root files only
/// when no generation pointer exists). Because both paths resolve inside the same immutable
/// `gen-<seq>` directory, callers passing the pair to file-based TLS loaders cannot straddle
/// a concurrent generation swap.
pub fn resolveActiveCertPaths(
    io: Io,
    dir: Dir,
    cert_dir_path: []const u8,
    out_cert_path: []u8,
    out_key_path: []u8,
) !ResolvedCertPaths {
    const max_attempts: u8 = 4;
    var attempt: u8 = 0;
    while (attempt < max_attempts) : (attempt += 1) {
        var gen_buf: [64]u8 = undefined;
        if (try readActiveGenName(io, dir, &gen_buf)) |gen_name| {
            var gen_dir = dir.openDir(io, gen_name, .{}) catch |err| switch (err) {
                error.FileNotFound => {
                    if (attempt + 1 < max_attempts) continue;
                    return error.FileNotFound;
                },
                else => return err,
            };
            gen_dir.close(io);
            const cert_path = std.fmt.bufPrint(out_cert_path, "{s}/{s}/fullchain.pem", .{ cert_dir_path, gen_name }) catch
                return error.BufferTooSmall;
            const key_path = std.fmt.bufPrint(out_key_path, "{s}/{s}/privkey.pem", .{ cert_dir_path, gen_name }) catch
                return error.BufferTooSmall;
            return .{ .cert_path = cert_path, .key_path = key_path };
        }
        const cert_path = std.fmt.bufPrint(out_cert_path, "{s}/fullchain.pem", .{cert_dir_path}) catch
            return error.BufferTooSmall;
        const key_path = std.fmt.bufPrint(out_key_path, "{s}/privkey.pem", .{cert_dir_path}) catch
            return error.BufferTooSmall;
        return .{ .cert_path = cert_path, .key_path = key_path };
    }
    return error.FileNotFound;
}

test "M12 atomic PEM save, reload, overwrite, and secureZero wipe" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const cert_v1 = "-----BEGIN CERTIFICATE-----\nV1CERT\n-----END CERTIFICATE-----\n";
    var key_v1 = "-----BEGIN PRIVATE KEY-----\nV1KEY\n-----END PRIVATE KEY-----\n".*;

    try saveCertPairAtomic(io, tmp.dir, cert_v1, &key_v1);

    var cert_buf: [1024]u8 = @splat(0);
    var key_buf: [1024]u8 = @splat(0);
    const loaded1 = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings(cert_v1, cert_buf[0..loaded1.cert_len]);
    try std.testing.expectEqualStrings(&key_v1, key_buf[0..loaded1.key_len]);

    var cpath_buf: [256]u8 = undefined;
    var kpath_buf: [256]u8 = undefined;
    const paths1 = try resolveActiveCertPaths(io, tmp.dir, "/etc/certs", &cpath_buf, &kpath_buf);
    try std.testing.expectEqualStrings("/etc/certs/gen-0000000000000001/fullchain.pem", paths1.cert_path);
    try std.testing.expectEqualStrings("/etc/certs/gen-0000000000000001/privkey.pem", paths1.key_path);

    // Undersized cert or key output buffers must return error.BufferTooSmall rather than truncating.
    var tiny_buf: [8]u8 = @splat(0);
    try std.testing.expectError(error.BufferTooSmall, loadCertPair(io, tmp.dir, &tiny_buf, &key_buf));
    try std.testing.expectError(error.BufferTooSmall, loadCertPair(io, tmp.dir, &cert_buf, &tiny_buf));

    // Overwrite atomically with v2 and wipe v1 key from RAM.
    const cert_v2 = "-----BEGIN CERTIFICATE-----\nV2CERT\n-----END CERTIFICATE-----\n";
    const key_v2 = "-----BEGIN PRIVATE KEY-----\nV2KEY\n-----END PRIVATE KEY-----\n";
    try saveCertPairAtomic(io, tmp.dir, cert_v2, key_v2);
    std.crypto.secureZero(u8, &key_v1);
    try std.testing.expect(std.mem.allEqual(u8, &key_v1, 0));

    const loaded2 = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings(cert_v2, cert_buf[0..loaded2.cert_len]);
    try std.testing.expectEqualStrings(key_v2, key_buf[0..loaded2.key_len]);
    if (comptime builtin.os.tag != .windows) {
        var cur_dir = try tmp.dir.openDir(io, current_link_name, .{});
        defer cur_dir.close(io);
        var key_file = try cur_dir.openFile(io, "privkey.pem", .{});
        defer key_file.close(io);
        const st = try key_file.stat(io);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);
    }
    std.crypto.secureZero(u8, key_buf[0..loaded2.key_len]);
}

test "bootstrap recognizes the lock when directory entries report an unknown kind" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try tmp.dir.createFile(io, save_lock_name, .{ .exclusive = true });
    lock.close(io);
    var contents: DirectoryContents = .{};
    try contents.record(io, tmp.dir, save_lock_name, .unknown);
    try std.testing.expect(contents.save_lock and !contents.data);
    if (comptime builtin.os.tag != .windows) {
        try tmp.dir.rename(save_lock_name, tmp.dir, "regular-file", io);
        try tmp.dir.symLink(io, "regular-file", save_lock_name, .{});
        contents = .{};
        try contents.record(io, tmp.dir, save_lock_name, .unknown);
        try std.testing.expect(contents.data and !contents.save_lock);
    }
}

test "interrupted marker publication reserves its sequence even without its generation" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const name = current_marker_tmp_prefix ++ "gen-0000000000000001";
    try writeFileAtomic(io, tmp.dir, name, "gen-0000000000000001");
    try std.testing.expectEqual(@as(u64, 1), scanMaxExistingGenSeq(io, tmp.dir, .bootstrap));
    const published = try publishGeneration(io, tmp.dir, "cert", "key", .bootstrap, null);
    try std.testing.expect(published.sync_error == null);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("gen-0000000000000002", (try readActiveGenName(io, tmp.dir, &buf)).?);
}

test "save locks exclude directory aliases without blocking independent publishers" {
    const io = std.testing.io;
    var a = std.testing.tmpDir(.{});
    defer a.cleanup();
    var b = std.testing.tmpDir(.{});
    defer b.cleanup();
    var alias = try a.dir.openDir(io, ".", .{});
    defer alias.close(io);
    const held = try SaveLock.acquire(io, a.dir);
    defer held.release(io);
    try std.testing.expectError(error.WouldBlock, SaveLock.acquireMode(io, alias, .try_once));
    if (!held.locked) return; // Unsupported filesystems serialize through the fallback.
    const independent = try SaveLock.acquireMode(io, b.dir, .try_once);
    defer independent.release(io);
    try std.testing.expect(independent.locked);
}

test "rollback restores the previous generation only while the renewal owns current" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try saveCertPairAtomic(io, tmp.dir, "previous", "previous-key");
    const first = try publishCertPairBefore(io, tmp.dir, "expired", "expired-key", std.math.maxInt(i64));
    const rollback = first.rollback.?;
    {
        const held = try SaveLock.acquire(io, tmp.dir);
        defer held.release(io);
        try std.testing.expectError(error.WouldBlock, rollback.restore(io, tmp.dir));
    }
    try rollback.restore(io, tmp.dir);
    try rollback.restore(io, tmp.dir);
    var cert: [64]u8 = undefined;
    var key: [64]u8 = undefined;
    const restored = try loadCertPair(io, tmp.dir, &cert, &key);
    try std.testing.expectEqualStrings("previous", cert[0..restored.cert_len]);
    try std.testing.expectEqualStrings("previous-key", key[0..restored.key_len]);
    const second = try publishCertPair(io, tmp.dir, "another", "another-key");
    try saveCertPairAtomic(io, tmp.dir, "operator", "operator-key");
    try second.rollback.?.restore(io, tmp.dir);
    const current = try loadCertPair(io, tmp.dir, &cert, &key);
    try std.testing.expectEqualStrings("operator", cert[0..current.cert_len]);
    try std.testing.expectEqualStrings("operator-key", key[0..current.key_len]);
}

test "rollback without a prior pointer exposes the legacy pair again" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeFileAtomic(io, tmp.dir, "fullchain.pem", "legacy");
    try writeKeyFileAtomic(io, tmp.dir, "privkey.pem", "legacy-key");
    const published = try publishCertPair(io, tmp.dir, "expired", "expired-key");
    try published.rollback.?.restore(io, tmp.dir);
    var cert: [64]u8 = undefined;
    var key: [64]u8 = undefined;
    const restored = try loadCertPair(io, tmp.dir, &cert, &key);
    try std.testing.expectEqualStrings("legacy", cert[0..restored.cert_len]);
    try std.testing.expectEqualStrings("legacy-key", key[0..restored.key_len]);
}

test "expired staged renewal leaves the active pair unchanged and permits retry" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try saveCertPairAtomic(io, tmp.dir, "old-cert", "old-key");
    try std.testing.expectError(error.CertificateExpired, publishCertPairBefore(io, tmp.dir, "expired", "key", 0));
    var cert: [64]u8 = undefined;
    var key: [64]u8 = undefined;
    const active = try loadCertPair(io, tmp.dir, &cert, &key);
    try std.testing.expectEqualStrings("old-cert", cert[0..active.cert_len]);
    try std.testing.expectEqualStrings("old-key", key[0..active.key_len]);
    const published = try publishCertPairBefore(io, tmp.dir, "new-cert", "new-key", std.math.maxInt(i64));
    try std.testing.expect(published.sync_error == null);
}

test "renewal skips a stale temporary pointer without its generation and retains the previous pair" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try saveCertPairAtomic(io, tmp.dir, "old-cert", "old-key");

    const missing = "gen-0000000000000002";
    if (comptime builtin.os.tag == .windows) {
        try writeFileAtomic(io, tmp.dir, current_marker_tmp_prefix ++ missing, missing);
    } else {
        try tmp.dir.symLink(io, missing, current_tmp_prefix ++ missing, .{ .is_directory = true });
    }

    const published = try publishCertPair(io, tmp.dir, "new-cert", "new-key");
    try std.testing.expect(published.sync_error == null);
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("gen-0000000000000003", (try readActiveGenName(io, tmp.dir, &buf)).?);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(io, missing, .{}));

    var cert: [64]u8 = undefined;
    var key: [64]u8 = undefined;
    const active = try loadCertPair(io, tmp.dir, &cert, &key);
    try std.testing.expectEqualStrings("new-cert", cert[0..active.cert_len]);
    try std.testing.expectEqualStrings("new-key", key[0..active.key_len]);
    var previous = try tmp.dir.openDir(io, "gen-0000000000000001", .{});
    defer previous.close(io);
    const retained = try loadCertPairFromDir(io, previous, &cert, &key);
    try std.testing.expectEqualStrings("old-cert", cert[0..retained.cert_len]);
    try std.testing.expectEqualStrings("old-key", key[0..retained.key_len]);
}

test "first publication preserves an existing generation pointer" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try saveCertPairAtomic(io, tmp.dir, "operator-cert", "operator-key");
    try std.testing.expectError(error.PathAlreadyExists, publishGeneration(io, tmp.dir, "new-cert", "new-key", .bootstrap, null));
    var cert: [64]u8 = undefined;
    var key: [64]u8 = undefined;
    const pair = try loadCertPair(io, tmp.dir, &cert, &key);
    try std.testing.expectEqualStrings("operator-cert", cert[0..pair.cert_len]);
    try std.testing.expectEqualStrings("operator-key", key[0..pair.key_len]);
}

test "saveCertPairAtomic retains N-1 generation, prunes < N-1 and stale temp markers without deleting higher concurrent generations" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const cert_v1 = "-----BEGIN CERTIFICATE-----\nGEN1\n-----END CERTIFICATE-----\n";
    const key_v1 = "-----BEGIN PRIVATE KEY-----\nKEY1\n-----END PRIVATE KEY-----\n";
    try saveCertPairAtomic(io, tmp.dir, cert_v1, key_v1);

    var gen1_buf: [64]u8 = undefined;
    const gen1 = (try readActiveGenName(io, tmp.dir, &gen1_buf)).?;

    // Oversized key payload fails before touching the active generation pointer.
    var huge_key: [pem_bytes_max + 1]u8 = @splat('A');
    try std.testing.expectError(
        error.PayloadTooLarge,
        saveCertPairAtomic(io, tmp.dir, "NEWCERT", &huge_key),
    );

    var cert_buf: [256]u8 = @splat(0);
    var key_buf: [256]u8 = @splat(0);
    const still_v1 = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings(cert_v1, cert_buf[0..still_v1.cert_len]);
    try std.testing.expectEqualStrings(key_v1, key_buf[0..still_v1.key_len]);

    // Simulate 20 orphaned gen-* directories and a 36-byte Windows temp marker left by prior crashed saves ahead of gen1.
    for (2..22) |seq| {
        var orphan_buf: [gen_name_len]u8 = undefined;
        const orphan_name = formatGenName(seq, &orphan_buf);
        try tmp.dir.createDir(io, orphan_name, .default_dir);
    }
    try writeFileDurableWithPermissions(io, tmp.dir, "current.gen.tmp-gen-0000000000000002", "gen-0000000000000002", null, true);

    // Rotating to v2 scans past all 20 orphans, retains gen1 (N-1), and prunes the older orphans and 36-byte temp marker.
    const cert_v2 = "-----BEGIN CERTIFICATE-----\nGEN2\n-----END CERTIFICATE-----\n";
    const key_v2 = "-----BEGIN PRIVATE KEY-----\nKEY2\n-----END PRIVATE KEY-----\n";
    try saveCertPairAtomic(io, tmp.dir, cert_v2, key_v2);

    var gen2_buf: [64]u8 = undefined;
    const gen2 = (try readActiveGenName(io, tmp.dir, &gen2_buf)).?;
    try std.testing.expect(!std.mem.eql(u8, gen1, gen2));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "current.gen.tmp-gen-0000000000000002", .{}));

    // Verify a concurrent writer's higher-numbered generation (seq > keep_seq) is never deleted by pruneStaleGenerations.
    var higher_buf: [gen_name_len]u8 = undefined;
    const higher_name = formatGenName(999, &higher_buf);
    try tmp.dir.createDir(io, higher_name, .default_dir);
    pruneStaleGenerations(io, tmp.dir, gen2, gen1);
    {
        var higher_dir = try tmp.dir.openDir(io, higher_name, .{});
        higher_dir.close(io);
    }
    try tmp.dir.deleteTree(io, higher_name);

    // N-1 (gen1) is retained for concurrent reader safety; rotating to v3 prunes gen1.
    {
        var g1_dir = try tmp.dir.openDir(io, gen1, .{});
        g1_dir.close(io);
    }
    const cert_v3 = "-----BEGIN CERTIFICATE-----\nGEN3\n-----END CERTIFICATE-----\n";
    const key_v3 = "-----BEGIN PRIVATE KEY-----\nKEY3\n-----END PRIVATE KEY-----\n";
    try saveCertPairAtomic(io, tmp.dir, cert_v3, key_v3);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(io, gen1, .{}));

    const loaded_v3 = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings(cert_v3, cert_buf[0..loaded_v3.cert_len]);
    try std.testing.expectEqualStrings(key_v3, key_buf[0..loaded_v3.key_len]);
}

test "loadCertPair and writeFileAtomic reject path traversal, invalid pointers, and self-heal non-symlink current" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Path traversal or slashes in writeFileAtomic are rejected with InvalidPath.
    try std.testing.expectError(error.InvalidPath, writeFileAtomic(io, tmp.dir, "../escape.pem", "DATA"));
    try std.testing.expectError(error.InvalidPath, writeFileAtomic(io, tmp.dir, "sub/file.pem", "DATA"));
    try std.testing.expectError(error.InvalidPath, writeFileAtomic(io, tmp.dir, "..", "DATA"));

    // 120-byte filename succeeds cleanly with writeFileAtomic.
    var name_120_buf: [120]u8 = undefined;
    @memset(name_120_buf[0..116], 'a');
    @memcpy(name_120_buf[116..120], ".pem");
    const name_120: []const u8 = &name_120_buf;
    try writeFileAtomic(io, tmp.dir, name_120, "OK120");

    // Seed legacy root files that must NOT be served when a generation pointer exists.
    try writeFileAtomic(io, tmp.dir, "fullchain.pem", "LEGACY_CERT");
    try writeKeyFileAtomic(io, tmp.dir, "privkey.pem", "LEGACY_KEY");

    var cert_buf: [256]u8 = @splat(0);
    var key_buf: [256]u8 = @splat(0);
    const legacy = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings("LEGACY_CERT", cert_buf[0..legacy.cert_len]);
    try std.testing.expectEqualStrings("LEGACY_KEY", key_buf[0..legacy.key_len]);

    if (comptime builtin.os.tag != .windows) {
        // Traversal or non-canonical target is rejected with InvalidPath.
        try tmp.dir.symLink(io, "../../etc", current_link_name, .{ .is_directory = true });
        try std.testing.expectError(error.InvalidPath, loadCertPair(io, tmp.dir, &cert_buf, &key_buf));
        try tmp.dir.deleteFile(io, current_link_name);

        // Dangling valid generation name returns FileNotFound rather than falling back to legacy.
        try tmp.dir.symLink(io, "gen-0000000000000099", current_link_name, .{ .is_directory = true });
        try std.testing.expectError(error.FileNotFound, loadCertPair(io, tmp.dir, &cert_buf, &key_buf));
        try tmp.dir.deleteFile(io, current_link_name);

        // Non-symlink directory at `current` is rejected by loadCertPair with InvalidPath,
        // and self-healed by saveCertPairAtomic.
        try tmp.dir.createDir(io, current_link_name, .default_dir);
        try std.testing.expectError(error.InvalidPath, loadCertPair(io, tmp.dir, &cert_buf, &key_buf));
        try tmp.dir.writeFile(io, .{ .sub_path = "current/keep", .data = "operator" });
        try std.testing.expectError(error.InvalidPath, publishCertPair(io, tmp.dir, "new-cert", "new-key"));
        try std.testing.expectError(error.InvalidPath, saveCertPairAtomic(io, tmp.dir, "new-cert", "new-key"));
        try tmp.dir.deleteFile(io, "current/keep");
        try saveCertPairAtomic(io, tmp.dir, "HEALED_CERT", "HEALED_KEY");
        const healed = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
        try std.testing.expectEqualStrings("HEALED_CERT", cert_buf[0..healed.cert_len]);
        try std.testing.expectEqualStrings("HEALED_KEY", key_buf[0..healed.key_len]);
    }
}

test "concurrent saveCertPairAtomic calls never leave current dangling or serve mismatched pairs" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try saveCertPairAtomic(io, tmp.dir, "CERT-0", "KEY-0");

    const WorkerCtx = struct {
        io: Io,
        dir: Dir,
        worker_id: u32,
        failed: *std.atomic.Value(bool),

        fn writerMain(ctx: @This()) void {
            for (0..6) |iter| {
                var cbuf: [64]u8 = undefined;
                var kbuf: [64]u8 = undefined;
                const c = std.fmt.bufPrint(&cbuf, "CERT-{d}-{d}", .{ ctx.worker_id, iter }) catch unreachable;
                const k = std.fmt.bufPrint(&kbuf, "KEY-{d}-{d}", .{ ctx.worker_id, iter }) catch unreachable;
                saveCertPairAtomic(ctx.io, ctx.dir, c, k) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
            }
        }

        fn readerMain(ctx: @This()) void {
            for (0..12) |_| {
                var cbuf: [64]u8 = undefined;
                var kbuf: [64]u8 = undefined;
                const loaded = loadCertPair(ctx.io, ctx.dir, &cbuf, &kbuf) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                const c = cbuf[0..loaded.cert_len];
                const k = kbuf[0..loaded.key_len];
                if (!std.mem.startsWith(u8, c, "CERT-") or !std.mem.startsWith(u8, k, "KEY-")) {
                    ctx.failed.store(true, .release);
                    return;
                }
                if (!std.mem.eql(u8, c[5..], k[4..])) {
                    ctx.failed.store(true, .release);
                    return;
                }
            }
        }
    };

    var failed = std.atomic.Value(bool).init(false);
    var writers: [3]std.Thread = undefined;
    for (0..writers.len) |i| {
        writers[i] = try std.Thread.spawn(.{}, WorkerCtx.writerMain, .{WorkerCtx{
            .io = io,
            .dir = tmp.dir,
            .worker_id = @intCast(i + 1),
            .failed = &failed,
        }});
    }
    var reader = try std.Thread.spawn(.{}, WorkerCtx.readerMain, .{WorkerCtx{
        .io = io,
        .dir = tmp.dir,
        .worker_id = 99,
        .failed = &failed,
    }});

    for (writers) |t| t.join();
    reader.join();

    try std.testing.expect(!failed.load(.acquire));

    var final_c: [64]u8 = undefined;
    var final_k: [64]u8 = undefined;
    const loaded_final = try loadCertPair(io, tmp.dir, &final_c, &final_k);
    try std.testing.expectEqualStrings(final_c[5..loaded_final.cert_len], final_k[4..loaded_final.key_len]);
}

/// Test operator that publishes complete generations of a provisioned set and
/// swaps them in while `ProvisionedSet.read` is partway through a read.
const SetPublisher = struct {
    io: Io,
    dir: Dir,
    style: Style,
    /// Publishes after this member is read, in attempts up to `swap_attempts`.
    member: usize,
    swap_attempts: u8,
    next: u8 = 'b',
    failed: bool = false,

    const Style = enum {
        /// The configured path is a symbolic link to a generation directory.
        directory_link,
        /// Members are links through a `..data` link, as on Kubernetes volumes.
        data_link,
        /// One member is replaced by rename inside the configured directory.
        replace_member,
    };
    const names = [_][:0]const u8{ "ca.pem", "server.crt", "server.key" };

    fn writeGeneration(io: Io, parent: Dir, name: []const u8, generation: u8) !void {
        var dir = try parent.createDirPathOpen(io, name, .{});
        defer dir.close(io);
        for (names) |member| {
            var buf: [32]u8 = undefined;
            const content = try std.fmt.bufPrint(&buf, "{s}-{c}", .{ member, generation });
            if (std.mem.eql(u8, member, "server.key")) {
                try writeKeyFileAtomic(io, dir, member, content);
            } else {
                try writeFileAtomic(io, dir, member, content);
                var file = try dir.openFile(io, member, .{});
                defer file.close(io);
                try file.setPermissions(io, .fromMode(0o644));
            }
        }
    }

    fn swapLink(io: Io, dir: Dir, target: []const u8, link: []const u8) !void {
        try dir.symLink(io, target, "link.tmp", .{ .is_directory = true });
        try dir.rename("link.tmp", dir, link, io);
    }

    fn publish(self: *SetPublisher) !void {
        defer self.next += 1;
        var buf: [16]u8 = undefined;
        switch (self.style) {
            .directory_link => {
                const name = try std.fmt.bufPrint(&buf, "gen-{c}", .{self.next});
                try writeGeneration(self.io, self.dir, name, self.next);
                try swapLink(self.io, self.dir, name, "live");
            },
            .data_link => {
                var set = try self.dir.openDir(self.io, "live", .{});
                defer set.close(self.io);
                const name = try std.fmt.bufPrint(&buf, "..gen-{c}", .{self.next});
                try writeGeneration(self.io, set, name, self.next);
                try swapLink(self.io, set, name, "..data");
            },
            .replace_member => {
                var set = try self.dir.openDir(self.io, "live", .{});
                defer set.close(self.io);
                const content = try std.fmt.bufPrint(&buf, "ca.pem-{c}", .{self.next});
                try writeFileAtomic(self.io, set, "ca.pem", content);
                var file = try set.openFile(self.io, "ca.pem", .{});
                defer file.close(self.io);
                try file.setPermissions(self.io, .fromMode(0o644));
            },
        }
    }

    fn afterMemberRead(context: ?*anyopaque, attempt: u8, member: usize) void {
        const self: *SetPublisher = @ptrCast(@alignCast(context.?));
        if (attempt > self.swap_attempts or member != self.member) return;
        self.publish() catch {
            self.failed = true;
        };
    }

    fn init(io: Io, dir: Dir, style: Style) !void {
        switch (style) {
            .directory_link => {
                try writeGeneration(io, dir, "gen-a", 'a');
                try dir.symLink(io, "gen-a", "live", .{ .is_directory = true });
            },
            .data_link => {
                var set = try dir.createDirPathOpen(io, "live", .{});
                defer set.close(io);
                try writeGeneration(io, set, "..gen-a", 'a');
                try set.symLink(io, "..gen-a", "..data", .{ .is_directory = true });
                for (names) |member| {
                    var buf: [32]u8 = undefined;
                    try set.symLink(io, try std.fmt.bufPrint(&buf, "..data/{s}", .{member}), member, .{});
                }
            },
            .replace_member => try writeGeneration(io, dir, "live", 'a'),
        }
    }
};

const TestSet = struct {
    bufs: [3][64]u8 = undefined,
    members: [3]ProvisionedMember = undefined,

    fn init(self: *TestSet) ProvisionedSet {
        for (&self.members, SetPublisher.names, &self.bufs, 0..) |*member, name, *buf, i| {
            member.* = .{ .name = name, .kind = if (i == 2) .private_key else .certificate, .out = buf };
        }
        return .{ .members = &self.members };
    }

    fn expectGeneration(self: *const TestSet, generation: u8) !void {
        for (self.members) |member| {
            try std.testing.expectEqual(generation, member.bytes[member.bytes.len - 1]);
        }
    }
};

test "provisioned sets are read as one snapshot across atomic generation swaps" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    for ([_]SetPublisher.Style{ .directory_link, .data_link }) |style| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try SetPublisher.init(io, tmp.dir, style);

        // Unchanged: one read.
        var steady: TestSet = .{};
        var steady_set = steady.init();
        try steady_set.read(io, tmp.dir, "live");
        try std.testing.expectEqual(@as(u8, 1), steady_set.attempts);
        try steady.expectGeneration('a');

        // A swap after the second member was read: without the identity checks
        // the key would come from generation b and the certificates from a.
        var publisher: SetPublisher = .{ .io = io, .dir = tmp.dir, .style = style, .member = 1, .swap_attempts = 1 };
        var swapped: TestSet = .{};
        var swapped_set = swapped.init();
        swapped_set.after_member_read = SetPublisher.afterMemberRead;
        swapped_set.context = &publisher;
        try swapped_set.read(io, tmp.dir, "live");
        try std.testing.expect(!publisher.failed);
        try std.testing.expectEqual(@as(u8, 2), swapped_set.attempts);
        try swapped.expectGeneration('b');

        // A set that never settles is refused after a bounded number of reads.
        var churn: SetPublisher = .{ .io = io, .dir = tmp.dir, .style = style, .member = 0, .swap_attempts = ProvisionedSet.attempts_max, .next = 'c' };
        var churned: TestSet = .{};
        var churned_set = churned.init();
        churned_set.after_member_read = SetPublisher.afterMemberRead;
        churned_set.context = &churn;
        try std.testing.expectError(error.ProvisionedSetChanged, churned_set.read(io, tmp.dir, "live"));
        try std.testing.expect(!churn.failed);
        try std.testing.expectEqual(ProvisionedSet.attempts_max, churned_set.attempts);
        try std.testing.expectEqual(@as(usize, 0), churned.members[0].bytes.len);
    }
}

test "a member replaced during a provisioned read is read again" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try SetPublisher.init(io, tmp.dir, .replace_member);
    var publisher: SetPublisher = .{ .io = io, .dir = tmp.dir, .style = .replace_member, .member = 2, .swap_attempts = 1 };
    var set: TestSet = .{};
    var reader = set.init();
    reader.after_member_read = SetPublisher.afterMemberRead;
    reader.context = &publisher;
    try reader.read(io, tmp.dir, "live");
    try std.testing.expect(!publisher.failed);
    try std.testing.expectEqual(@as(u8, 2), reader.attempts);
    try std.testing.expectEqualStrings("ca.pem-b", set.members[0].bytes);
    try std.testing.expectEqualStrings("server.crt-a", set.members[1].bytes);
}

test "provisioned certificates may not be writable by group or other users" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try SetPublisher.init(io, tmp.dir, .replace_member);
    var live = try tmp.dir.openDir(io, "live", .{});
    defer live.close(io);

    const Case = struct { name: [:0]const u8, mode: std.posix.mode_t, expected: ?anyerror };
    const cases = [_]Case{
        .{ .name = "ca.pem", .mode = 0o664, .expected = error.UnsafeCertificatePermissions },
        .{ .name = "ca.pem", .mode = 0o646, .expected = error.UnsafeCertificatePermissions },
        .{ .name = "ca.pem", .mode = 0o444, .expected = null },
        .{ .name = "server.crt", .mode = 0o620, .expected = error.UnsafeCertificatePermissions },
        .{ .name = "server.crt", .mode = 0o600, .expected = null },
        .{ .name = "server.key", .mode = 0o644, .expected = error.UnsafePrivateKeyPermissions },
        .{ .name = "server.key", .mode = 0o640, .expected = null },
    };
    for (cases) |case| {
        var file = try live.openFile(io, case.name, .{});
        defer file.close(io);
        try file.setPermissions(io, .fromMode(case.mode));
        var set: TestSet = .{};
        var reader = set.init();
        if (case.expected) |expected| {
            try std.testing.expectError(expected, reader.read(io, tmp.dir, "live"));
            try std.testing.expectEqualStrings(case.name, reader.failed.?);
            try file.setPermissions(io, .fromMode(if (std.mem.eql(u8, case.name, "server.key")) 0o600 else 0o644));
        } else {
            try reader.read(io, tmp.dir, "live");
        }
    }
    try live.deleteFile(io, "server.crt");
    var set: TestSet = .{};
    var reader = set.init();
    try std.testing.expectError(error.FileNotFound, reader.read(io, tmp.dir, "live"));
    try std.testing.expectEqualStrings("server.crt", reader.failed.?);
}
