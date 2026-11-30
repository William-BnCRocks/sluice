//! storage: Atomic PEM certificate and private key persistence on disk using
//! dual-generation staging (`gen-a` / `gen-b`), write-to-temp + rename semantics,
//! bounded buffers, owner-only `0600` key permissions, and `secureZero` wiping.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const assert = std.debug.assert;

pub const pem_bytes_max: usize = 32 * 1024;

pub const StorageError = error{
    PayloadTooLarge,
    BufferTooSmall,
    InvalidPath,
};

fn writeFileAtomicWithPermissions(
    io: Io,
    dir: Dir,
    filename: []const u8,
    data: []const u8,
    explicit_permissions: ?Io.File.Permissions,
) !void {
    if (filename.len == 0 or filename.len > 120) return error.InvalidPath;
    if (data.len > pem_bytes_max) return error.PayloadTooLarge;

    var tmp_name_buf: [128]u8 = undefined;
    const tmp_name = std.fmt.bufPrint(&tmp_name_buf, "{s}.tmp", .{filename}) catch return error.InvalidPath;

    var file = try dir.createFile(io, tmp_name, .{
        .truncate = true,
        .permissions = explicit_permissions orelse .default_file,
    });
    var closed = false;
    errdefer {
        if (!closed) file.close(io);
        dir.deleteFile(io, tmp_name) catch {};
    }

    if (comptime builtin.os.tag != .windows) {
        if (explicit_permissions) |perms| {
            try file.setPermissions(io, perms);
        }
    }
    try file.writeStreamingAll(io, data);
    file.close(io);
    closed = true;

    try dir.rename(tmp_name, dir, filename, io);
}

/// Atomically writes `data` to `filename` inside `dir` by writing `<filename>.tmp`
/// and renaming it into place so concurrent readers never observe partial files.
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

fn readActiveGenerationSlot(io: Io, dir: Dir) ?u8 {
    var gen_buf: [16]u8 = undefined;
    const raw = dir.readFile(io, "active-gen", &gen_buf) catch return null;
    const trimmed = std.mem.trim(u8, raw, " \r\n\t");
    if (std.mem.eql(u8, trimmed, "a")) return 'a';
    if (std.mem.eql(u8, trimmed, "b")) return 'b';
    return null;
}

fn genCertFilename(slot: u8) []const u8 {
    return if (slot == 'b') "fullchain.gen-b.pem" else "fullchain.gen-a.pem";
}

fn genKeyFilename(slot: u8) []const u8 {
    return if (slot == 'b') "privkey.gen-b.pem" else "privkey.gen-a.pem";
}

/// Atomically stages a certificate chain and private key PEM pair into an inactive
/// generation slot (`gen-a` or `gen-b`), flips `active-gen` only after both writes
/// and `0600` key permission updates succeed, and mirrors `fullchain.pem` / `privkey.pem`.
pub fn saveCertPairAtomic(
    io: Io,
    dir: Dir,
    cert_pem: []const u8,
    key_pem: []const u8,
) !void {
    const cur_slot = readActiveGenerationSlot(io, dir);
    const next_slot: u8 = if (cur_slot != null and cur_slot.? == 'a') 'b' else 'a';

    try writeFileAtomic(io, dir, genCertFilename(next_slot), cert_pem);
    try writeKeyFileAtomic(io, dir, genKeyFilename(next_slot), key_pem);
    try writeFileAtomic(io, dir, "active-gen", if (next_slot == 'b') "b" else "a");

    // Mirror canonical filenames for path-based readers (e.g. SSL_CTX reloadPemFiles).
    try writeFileAtomic(io, dir, "fullchain.pem", cert_pem);
    try writeKeyFileAtomic(io, dir, "privkey.pem", key_pem);
}

fn enforceKeyFilePermissions(io: Io, dir: Dir, key_filename: []const u8) !void {
    if (comptime builtin.os.tag != .windows) {
        var key_file = try dir.openFile(io, key_filename, .{});
        defer key_file.close(io);
        try key_file.setPermissions(io, .fromMode(0o600));
    }
}

/// Loads a matched `fullchain` and `privkey` PEM pair from the active generation
/// (or canonical `fullchain.pem` / `privkey.pem` when no generation marker exists),
/// enforcing owner-only (`0600`) permissions on the private key on POSIX targets.
pub fn loadCertPair(
    io: Io,
    dir: Dir,
    out_cert: []u8,
    out_key: []u8,
) !struct { cert_len: usize, key_len: usize } {
    if (readActiveGenerationSlot(io, dir)) |slot| {
        const cert_name = genCertFilename(slot);
        const key_name = genKeyFilename(slot);
        const cert_slice = try dir.readFile(io, cert_name, out_cert);
        try enforceKeyFilePermissions(io, dir, key_name);
        const key_slice = try dir.readFile(io, key_name, out_key);
        // Best-effort enforcement on canonical privkey.pem if present.
        enforceKeyFilePermissions(io, dir, "privkey.pem") catch {};
        return .{ .cert_len = cert_slice.len, .key_len = key_slice.len };
    }

    const cert_slice = try dir.readFile(io, "fullchain.pem", out_cert);
    try enforceKeyFilePermissions(io, dir, "privkey.pem");
    const key_slice = try dir.readFile(io, "privkey.pem", out_key);
    return .{ .cert_len = cert_slice.len, .key_len = key_slice.len };
}

test "M12 & M59 atomic dual-generation PEM save, reload, overwrite, and secureZero wipe" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const cert_v1 = "-----BEGIN CERTIFICATE-----\nV1CERT\n-----END CERTIFICATE-----\n";
    var key_v1 = "-----BEGIN PRIVATE KEY-----\nV1KEY\n-----END PRIVATE KEY-----\n".*;

    try saveCertPairAtomic(io, tmp.dir, cert_v1, &key_v1);
    try std.testing.expectEqual(@as(?u8, 'a'), readActiveGenerationSlot(io, tmp.dir));

    var cert_buf: [1024]u8 = @splat(0);
    var key_buf: [1024]u8 = @splat(0);
    const loaded1 = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings(cert_v1, cert_buf[0..loaded1.cert_len]);
    try std.testing.expectEqualStrings(&key_v1, key_buf[0..loaded1.key_len]);

    // Overwrite atomically with v2 (flips to generation 'b') and wipe v1 key from RAM.
    const cert_v2 = "-----BEGIN CERTIFICATE-----\nV2CERT\n-----END CERTIFICATE-----\n";
    const key_v2 = "-----BEGIN PRIVATE KEY-----\nV2KEY\n-----END PRIVATE KEY-----\n";
    try saveCertPairAtomic(io, tmp.dir, cert_v2, key_v2);
    try std.testing.expectEqual(@as(?u8, 'b'), readActiveGenerationSlot(io, tmp.dir));
    std.crypto.secureZero(u8, &key_v1);
    try std.testing.expect(std.mem.allEqual(u8, &key_v1, 0));

    // Simulate an interrupted v3 write that staged fullchain.gen-a.pem but failed before active-gen flipped:
    // loadCertPair must still return the matched v2 pair from generation 'b'.
    try writeFileAtomic(io, tmp.dir, "fullchain.gen-a.pem", "-----BEGIN CERTIFICATE-----\nPARTIAL_V3\n-----END CERTIFICATE-----\n");

    const loaded2 = try loadCertPair(io, tmp.dir, &cert_buf, &key_buf);
    try std.testing.expectEqualStrings(cert_v2, cert_buf[0..loaded2.cert_len]);
    try std.testing.expectEqualStrings(key_v2, key_buf[0..loaded2.key_len]);
    if (comptime builtin.os.tag != .windows) {
        var key_file = try tmp.dir.openFile(io, "privkey.gen-b.pem", .{});
        defer key_file.close(io);
        const st = try key_file.stat(io);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);
    }
    std.crypto.secureZero(u8, key_buf[0..loaded2.key_len]);
}
