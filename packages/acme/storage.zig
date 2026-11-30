//! storage: Atomic PEM certificate and private key persistence on disk using
//! write-to-temp + rename semantics, bounded buffers, and `secureZero` wiping.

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

/// Atomically persists a certificate chain and private key PEM pair into `dir`.
pub fn saveCertPairAtomic(
    io: Io,
    dir: Dir,
    cert_pem: []const u8,
    key_pem: []const u8,
) !void {
    try writeFileAtomic(io, dir, "fullchain.pem", cert_pem);
    try writeKeyFileAtomic(io, dir, "privkey.pem", key_pem);
}

/// Loads `fullchain.pem` and `privkey.pem` into caller-owned fixed buffers,
/// enforcing owner-only (`0600`) permissions on `privkey.pem` on POSIX targets.
pub fn loadCertPair(
    io: Io,
    dir: Dir,
    out_cert: []u8,
    out_key: []u8,
) !struct { cert_len: usize, key_len: usize } {
    const cert_slice = try dir.readFile(io, "fullchain.pem", out_cert);
    if (comptime builtin.os.tag != .windows) {
        var key_file = try dir.openFile(io, "privkey.pem", .{});
        defer key_file.close(io);
        try key_file.setPermissions(io, .fromMode(0o600));
    }
    const key_slice = try dir.readFile(io, "privkey.pem", out_key);
    return .{ .cert_len = cert_slice.len, .key_len = key_slice.len };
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
        var key_file = try tmp.dir.openFile(io, "privkey.pem", .{});
        defer key_file.close(io);
        const st = try key_file.stat(io);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);
    }
    std.crypto.secureZero(u8, key_buf[0..loaded2.key_len]);
}
