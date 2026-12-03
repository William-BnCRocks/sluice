//! Operating-system root loading for the derived core HTTPS TLS client.
//!
//! Zig 0.17's `Certificate.Bundle.rescan` returns from inside its Windows
//! `CertEnumCertificatesInStore` loop when an allocation or parse fails. The
//! certificate context of that iteration is then never freed, and the
//! `CertCloseStore(.CHECK)` assertion aborts the process. `rescanSystemRoots`
//! replaces only that loop: it opens the same `ROOT` store with the same calls
//! and adds each certificate with the same `Bundle.parseCert`, so validity and
//! duplicate handling are unchanged. It frees the context of an early exit
//! exactly once, before the store is closed. Other hosts use `Bundle.rescan`.
//!
//! A null from `CertEnumCertificatesInStore` is accepted as the end of the
//! store only for the documented end-of-store codes; any other last error is
//! an enumeration failure and the scan fails with `error.Unexpected`.
//!
//! `Bundle` stores offsets as `u32`, so a certificate whose start or end
//! offset does not fit fails the scan with `CertificateAuthorityBundleTooBig`
//! before it is copied.
//!
//! On error the bundle is left empty (its capacity is kept, so it still needs
//! `deinit`); a partly enumerated store is never returned as the system roots.
const std = @import("std");
const builtin = @import("builtin");
const Bundle = std.crypto.Certificate.Bundle;

pub const Error = Bundle.RescanError;

/// Clears `bundle` and loads the host's trusted roots into it, like
/// `Bundle.rescan`.
pub fn rescanSystemRoots(bundle: *Bundle, gpa: std.mem.Allocator, io: std.Io, now: std.Io.Timestamp) Error!void {
    errdefer {
        bundle.bytes.clearRetainingCapacity();
        bundle.map.clearRetainingCapacity();
    }
    if (builtin.os.tag != .windows) return bundle.rescan(gpa, io, now);
    return rescanWindows(bundle, gpa, now.toSeconds());
}

fn rescanWindows(bundle: *Bundle, gpa: std.mem.Allocator, now_sec: i64) Error!void {
    const w = std.os.windows;
    const crypt32 = w.crypt32;
    bundle.bytes.clearRetainingCapacity();
    bundle.map.clearRetainingCapacity();

    const root = [4:0]u16{ 'R', 'O', 'O', 'T' };
    const store = crypt32.CertOpenSystemStoreW(.NULL, &root) orelse switch (w.GetLastError()) {
        .FILE_NOT_FOUND => return error.FileNotFound,
        else => |err| return w.unexpectedError(err),
    };
    // Runs after the loop's errdefer, so no context is outstanding here.
    defer std.debug.assert(crypt32.CertCloseStore(store, .{ .CHECK = std.debug.runtime_safety }).toBool());

    // Each call frees the context passed to it, even when it fails; a null
    // result ends the walk with nothing left to free.
    var next = crypt32.CertEnumCertificatesInStore(store, null);
    while (next) |context| : (next = crypt32.CertEnumCertificatesInStore(store, context)) {
        errdefer std.debug.assert(crypt32.CertFreeCertificateContext(context).toBool());
        const start = try certificateStart(bundle.bytes.items.len, context.cbCertEncoded);
        try bundle.bytes.appendSlice(gpa, context.pbCertEncoded[0..context.cbCertEncoded]);
        try bundle.parseCert(gpa, start, now_sec);
    }
    // Read the last error of the null result before any other Win32 call.
    try enumerationEnd(w.GetLastError());
    bundle.bytes.shrinkAndFree(gpa, bundle.bytes.items.len);
}

/// The `u32` offset at which a certificate of `len` bytes is appended to a
/// bundle holding `current` bytes, if both its start and its end fit in the
/// `u32` offsets of `Bundle`. Subtraction keeps the check overflow-free for
/// any `usize`.
fn certificateStart(current: usize, len: usize) error{CertificateAuthorityBundleTooBig}!u32 {
    const limit = std.math.maxInt(u32);
    if (current > limit or len > limit - current) return error.CertificateAuthorityBundleTooBig;
    return @intCast(current);
}

/// Whether the last error after a null `CertEnumCertificatesInStore` result
/// means the whole store was enumerated. `CRYPT_E_NOT_FOUND` is the end of the
/// store, and `ERROR_NO_MORE_FILES` is its documented form for external
/// stores. Other codes are not passed to `unexpectedError`, whose trace names
/// the code and is not meant for values outside `Win32Error`.
fn enumerationEnd(status: std.os.windows.Win32Error) error{Unexpected}!void {
    switch (status) {
        .CRYPT_E_NOT_FOUND, .NO_MORE_FILES => {},
        else => return error.Unexpected,
    }
}

fn expectEmpty(bundle: Bundle) !void {
    try std.testing.expectEqual(@as(usize, 0), bundle.bytes.items.len);
    try std.testing.expectEqual(@as(u32, 0), bundle.map.count());
}

/// Fails unless `actual` holds exactly the roots of `expected`: the same
/// number of subjects, each with the same certificate bytes.
fn expectSameRoots(expected: Bundle, actual: Bundle) !void {
    const der = std.crypto.Certificate.der;
    try std.testing.expectEqual(expected.map.count(), actual.map.count());
    var it = expected.map.iterator();
    while (it.next()) |entry| {
        const subject = expected.bytes.items[entry.key_ptr.start..entry.key_ptr.end];
        const index = actual.find(subject) orelse return error.TestExpectedEqual;
        const want = try der.Element.parse(expected.bytes.items, entry.value_ptr.*);
        const got = try der.Element.parse(actual.bytes.items, index);
        try std.testing.expectEqualSlices(
            u8,
            expected.bytes.items[entry.value_ptr.*..want.slice.end],
            actual.bytes.items[index..got.slice.end],
        );
    }
}

test "rescanSystemRoots rejects roots whose offsets do not fit the bundle" {
    const limit: usize = std.math.maxInt(u32);
    try std.testing.expectEqual(@as(u32, 0), try certificateStart(0, limit));
    try std.testing.expectEqual(@as(u32, 0), try certificateStart(0, 0));
    try std.testing.expectEqual(@as(u32, limit - 10), try certificateStart(limit - 10, 10));
    try std.testing.expectEqual(@as(u32, limit), try certificateStart(limit, 0));
    try std.testing.expectError(error.CertificateAuthorityBundleTooBig, certificateStart(limit - 10, 11));
    try std.testing.expectError(error.CertificateAuthorityBundleTooBig, certificateStart(limit, 1));
    try std.testing.expectError(error.CertificateAuthorityBundleTooBig, certificateStart(1, limit));
    if (@bitSizeOf(usize) > 32) {
        try std.testing.expectError(error.CertificateAuthorityBundleTooBig, certificateStart(limit + 1, 0));
        try std.testing.expectError(error.CertificateAuthorityBundleTooBig, certificateStart(std.math.maxInt(usize), 0));
    }
}

test "rescanSystemRoots reports allocation failure and leaves no partial roots" {
    var bundle: Bundle = .empty;
    defer bundle.deinit(std.testing.allocator);
    const now = std.Io.Clock.real.now(std.testing.io);
    // A host without a system store succeeds without allocating.
    rescanSystemRoots(&bundle, std.testing.failing_allocator, std.testing.io, now) catch {};
    try expectEmpty(bundle);
}

test "rescanSystemRoots accepts only end-of-store codes after the last root" {
    try enumerationEnd(.CRYPT_E_NOT_FOUND);
    try enumerationEnd(.NO_MORE_FILES);
    try std.testing.expectError(error.Unexpected, enumerationEnd(.SUCCESS));
    try std.testing.expectError(error.Unexpected, enumerationEnd(.ACCESS_DENIED));
    try std.testing.expectError(error.Unexpected, enumerationEnd(.NOT_ENOUGH_MEMORY));
    // E_INVALIDARG, which has no `Win32Error` name.
    try std.testing.expectError(error.Unexpected, enumerationEnd(@fromBackingInt(@intCast(0x80070057))));
}

test "rescanSystemRoots on Windows returns OutOfMemory at every allocation instead of aborting" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io);

    var counter: std.testing.FailingAllocator = .init(gpa, .{});
    var full: Bundle = .empty;
    defer full.deinit(gpa);
    try rescanSystemRoots(&full, counter.allocator(), io, now);
    if (full.map.count() == 0) return error.SkipZigTest; // empty ROOT store: nothing is allocated

    // Allocation failure before, during and after the enumeration of a
    // context. Before the fix the first one aborted in CertCloseStore.
    {
        var bundle: Bundle = .empty;
        defer bundle.deinit(gpa);
        try std.testing.expectError(error.OutOfMemory, rescanSystemRoots(&bundle, std.testing.failing_allocator, io, now));
        try expectEmpty(bundle);
    }

    for (0..counter.allocations) |fail_index| {
        var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = fail_index });
        var bundle: Bundle = .empty;
        defer bundle.deinit(gpa);
        if (rescanSystemRoots(&bundle, failing.allocator(), io, now)) |_| {
            // Only the final shrink may swallow a failure; the roots are complete.
            try expectSameRoots(full, bundle);
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try expectEmpty(bundle);
        }
    }

    // The bundle is still usable for a complete reload afterwards.
    var bundle: Bundle = .empty;
    defer bundle.deinit(gpa);
    try std.testing.expectError(error.OutOfMemory, rescanSystemRoots(&bundle, std.testing.failing_allocator, io, now));
    try rescanSystemRoots(&bundle, gpa, io, now);
    try expectSameRoots(full, bundle);
}
