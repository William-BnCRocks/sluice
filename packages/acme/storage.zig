//! storage: Atomic, durable PEM certificate and private key persistence on disk
//! using generation directories, explicit fsync barriers, single atomic pointer
//! swap, bounded buffers, and `secureZero` wiping.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const assert = std.debug.assert;

pub const pem_bytes_max: usize = 32 * 1024;
pub const active_cert_subpath = if (builtin.os.tag == .windows) "fullchain.pem" else "current/fullchain.pem";
pub const active_key_subpath = if (builtin.os.tag == .windows) "privkey.pem" else "current/privkey.pem";

const current_link_name = "current";
const current_tmp_prefix = "current.tmp-";
const current_marker_name = "current.gen";
const current_marker_tmp_prefix = "current.gen.tmp-";
const gen_prefix = "gen-";
const gen_name_len: usize = gen_prefix.len + 16;

pub const StorageError = error{
    PayloadTooLarge,
    BufferTooSmall,
    InvalidPath,
};

pub const LoadedCertPair = struct {
    cert_len: usize,
    key_len: usize,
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
    if (!isSafeSingleFilename(filename, 124)) return error.InvalidPath;
    if (data.len > pem_bytes_max) return error.PayloadTooLarge;

    if (exclusive) {
        dir.deleteFile(io, filename) catch {};
    }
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

    var tmp_name_buf: [128]u8 = undefined;
    const tmp_name = std.fmt.bufPrint(&tmp_name_buf, "{s}.tmp", .{filename}) catch return error.InvalidPath;

    try writeFileDurableWithPermissions(io, dir, tmp_name, data, explicit_permissions, true);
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

fn scanMaxExistingGenSeq(io: Io, dir: Dir) u64 {
    var iter_dir = dir.openDir(io, ".", .{ .iterate = true }) catch return 0;
    defer iter_dir.close(io);
    var it = iter_dir.iterateAssumeFirstIteration();
    var max_seq: u64 = 0;
    while (it.next(io) catch null) |entry| {
        if (parseGenSeq(entry.name)) |seq| {
            if (seq > max_seq) max_seq = seq;
        }
    }
    return max_seq;
}

fn pruneStaleGenerations(io: Io, dir: Dir, keep_current: []const u8, keep_previous: ?[]const u8) void {
    var iter_dir = dir.openDir(io, ".", .{ .iterate = true }) catch return;
    defer iter_dir.close(io);

    // Collect up to 16 stale entries per pass to avoid mutating the directory while iterating.
    var stale_names: [16][32]u8 = undefined;
    var stale_lens: [16]usize = @splat(0);
    var stale_is_dir: [16]bool = @splat(false);
    var stale_count: usize = 0;

    var it = iter_dir.iterateAssumeFirstIteration();
    while (it.next(io) catch null) |entry| {
        if (stale_count >= stale_names.len) break;
        if (parseGenSeq(entry.name) != null) {
            if (std.mem.eql(u8, entry.name, keep_current)) continue;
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
            if (entry.name.len <= 32) {
                @memcpy(stale_names[stale_count][0..entry.name.len], entry.name);
                stale_lens[stale_count] = entry.name.len;
                stale_is_dir[stale_count] = false;
                stale_count += 1;
            }
        }
    }

    for (0..stale_count) |i| {
        const name = stale_names[i][0..stale_lens[i]];
        if (stale_is_dir[i]) {
            dir.deleteTree(io, name) catch {};
        } else {
            dir.deleteFile(io, name) catch {};
        }
    }
}

/// Atomically writes `data` to `filename` inside `dir` by writing `<filename>.tmp`
/// with exclusive creation, fsyncing the file, renaming it into place, and fsyncing
/// `dir` so concurrent readers never observe partial files.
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

/// Atomically and durably persists a certificate chain and private key PEM pair
/// into `dir`. Writes both files into a fresh generation directory, fsyncs both
/// files, the generation directory, and the parent directory, then publishes the
/// pair via a single atomic pointer swap (`current` symlink on POSIX, `current.gen`
/// marker on Windows) followed by a parent directory fsync so readers never observe
/// a torn or mismatched cert/key pair. Retains the immediate previous generation
/// (`N-1`) and prunes older generations (`<= N-2`) so in-flight concurrent readers
/// never hit `FileNotFound` mid-rotation.
pub fn saveCertPairAtomic(
    io: Io,
    dir: Dir,
    cert_pem: []const u8,
    key_pem: []const u8,
) !void {
    if (cert_pem.len > pem_bytes_max or key_pem.len > pem_bytes_max) {
        return error.PayloadTooLarge;
    }

    var prev_buf: [64]u8 = undefined;
    const prev_gen: ?[]const u8 = readActiveGenName(io, dir, &prev_buf) catch |err| switch (err) {
        error.InvalidPath => blk: {
            // If `current` was corrupted into a non-symlink or invalid target (e.g. `cp -rL`),
            // remove the broken entry so saveCertPairAtomic can self-heal.
            if (comptime builtin.os.tag == .windows) {
                dir.deleteFile(io, current_marker_name) catch {};
            } else {
                dir.deleteFile(io, current_link_name) catch {
                    dir.deleteTree(io, current_link_name) catch {};
                };
            }
            break :blk null;
        },
    };

    const prev_seq: u64 = if (prev_gen) |name| (parseGenSeq(name) orelse 0) else 0;
    const scanned_max = scanMaxExistingGenSeq(io, dir);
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

    {
        var gen_dir = try dir.openDir(io, gen_name, .{});
        defer gen_dir.close(io);

        try writeFileDurableWithPermissions(io, gen_dir, "fullchain.pem", cert_pem, null, true);
        try writeFileDurableWithPermissions(io, gen_dir, "privkey.pem", key_pem, key_perms, true);
        try syncDir(io, gen_dir);
    }

    // Ensure the new generation directory entry is durable in `dir` before swapping `current`.
    try syncDir(io, dir);

    if (comptime builtin.os.tag == .windows) {
        var tmp_marker_buf: [current_marker_tmp_prefix.len + gen_name_len]u8 = undefined;
        const tmp_marker = std.fmt.bufPrint(&tmp_marker_buf, "{s}{s}", .{ current_marker_tmp_prefix, gen_name }) catch unreachable;
        try writeFileDurableWithPermissions(io, dir, tmp_marker, gen_name, null, true);
        errdefer if (!committed) dir.deleteFile(io, tmp_marker) catch {};
        try dir.rename(tmp_marker, dir, current_marker_name, io);
        committed = true;
    } else {
        var tmp_link_buf: [current_tmp_prefix.len + gen_name_len]u8 = undefined;
        const tmp_link_name = std.fmt.bufPrint(&tmp_link_buf, "{s}{s}", .{ current_tmp_prefix, gen_name }) catch unreachable;
        dir.deleteFile(io, tmp_link_name) catch {};
        try dir.symLink(io, gen_name, tmp_link_name, .{ .is_directory = true });
        errdefer if (!committed) dir.deleteFile(io, tmp_link_name) catch {};
        try dir.rename(tmp_link_name, dir, current_link_name, io);
        // Pointer swap is now live; never delete `gen_name` if the post-rename parent sync fails.
        committed = true;
        try syncDir(io, dir);
    }

    pruneStaleGenerations(io, dir, gen_name, prev_gen);
}

fn loadCertPairFromDir(
    io: Io,
    dir: Dir,
    out_cert: []u8,
    out_key: []u8,
) !LoadedCertPair {
    var cert_file = try dir.openFile(io, "fullchain.pem", .{});
    defer cert_file.close(io);
    const cert_len = try readOpenFileAll(io, cert_file, out_cert);

    var key_file = try dir.openFile(io, "privkey.pem", .{});
    defer key_file.close(io);

    if (comptime builtin.os.tag != .windows) {
        const st = try key_file.stat(io);
        if ((st.permissions.toMode() & 0o777) != 0o600) {
            try key_file.setPermissions(io, .fromMode(0o600));
        }
    }
    const key_len = try readOpenFileAll(io, key_file, out_key);
    return .{ .cert_len = cert_len, .key_len = key_len };
}

/// Loads `fullchain.pem` and `privkey.pem` from the active generation directory
/// (falling back to legacy root files only when no generation pointer exists)
/// into caller-owned fixed buffers, enforcing owner-only (`0600`) permissions
/// on `privkey.pem` on POSIX targets and returning `error.BufferTooSmall` if
/// either output buffer is smaller than the stored PEM payload.
pub fn loadCertPair(
    io: Io,
    dir: Dir,
    out_cert: []u8,
    out_key: []u8,
) !LoadedCertPair {
    var attempt: u8 = 0;
    while (attempt < 2) : (attempt += 1) {
        var gen_buf: [64]u8 = undefined;
        if (try readActiveGenName(io, dir, &gen_buf)) |gen_name| {
            var gen_dir = dir.openDir(io, gen_name, .{}) catch |err| switch (err) {
                error.FileNotFound => {
                    if (attempt == 0) continue;
                    return error.FileNotFound;
                },
                else => return err,
            };
            defer gen_dir.close(io);
            return loadCertPairFromDir(io, gen_dir, out_cert, out_key);
        }
        return loadCertPairFromDir(io, dir, out_cert, out_key);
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

test "saveCertPairAtomic retains N-1 generation, prunes <= N-2 and orphaned directories, and preserves prior pair on failure" {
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

    // Simulate 20 orphaned gen-* directories left by prior crashed saves ahead of gen1.
    for (2..22) |seq| {
        var orphan_buf: [gen_name_len]u8 = undefined;
        const orphan_name = formatGenName(seq, &orphan_buf);
        try tmp.dir.createDir(io, orphan_name, .default_dir);
    }

    // Rotating to v2 scans past all 20 orphans, retains gen1 (N-1), and prunes the orphans.
    const cert_v2 = "-----BEGIN CERTIFICATE-----\nGEN2\n-----END CERTIFICATE-----\n";
    const key_v2 = "-----BEGIN PRIVATE KEY-----\nKEY2\n-----END PRIVATE KEY-----\n";
    try saveCertPairAtomic(io, tmp.dir, cert_v2, key_v2);

    var gen2_buf: [64]u8 = undefined;
    const gen2 = (try readActiveGenName(io, tmp.dir, &gen2_buf)).?;
    try std.testing.expect(!std.mem.eql(u8, gen1, gen2));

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
        try saveCertPairAtomic(io, tmp.dir, "HEALED_CERT", "HEALED_KEY");
        const healed = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
        try std.testing.expectEqualStrings("HEALED_CERT", cert_buf[0..healed.cert_len]);
        try std.testing.expectEqualStrings("HEALED_KEY", key_buf[0..healed.key_len]);
    }
}
