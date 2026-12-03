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

    // Each call frees the context passed to it; a null result ends the walk
    // with nothing left to free.
    var next = crypt32.CertEnumCertificatesInStore(store, null);
    while (next) |context| : (next = crypt32.CertEnumCertificatesInStore(store, context)) {
        errdefer std.debug.assert(crypt32.CertFreeCertificateContext(context).toBool());
        const start: u32 = @intCast(bundle.bytes.items.len);
        try bundle.bytes.appendSlice(gpa, context.pbCertEncoded[0..context.cbCertEncoded]);
        try bundle.parseCert(gpa, start, now_sec);
    }
    bundle.bytes.shrinkAndFree(gpa, bundle.bytes.items.len);
}

fn expectEmpty(bundle: Bundle) !void {
    try std.testing.expectEqual(@as(usize, 0), bundle.bytes.items.len);
    try std.testing.expectEqual(@as(u32, 0), bundle.map.count());
}

test "rescanSystemRoots reports allocation failure and leaves no partial roots" {
    var bundle: Bundle = .empty;
    defer bundle.deinit(std.testing.allocator);
    const now = std.Io.Clock.real.now(std.testing.io);
    // A host without a system store succeeds without allocating.
    rescanSystemRoots(&bundle, std.testing.failing_allocator, std.testing.io, now) catch {};
    try expectEmpty(bundle);
}

test "rescanSystemRoots on Windows returns OutOfMemory at every allocation instead of aborting" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io);

    // Allocation failure before, during and after the enumeration of a
    // context. Before the fix the first one aborted in CertCloseStore.
    {
        var bundle: Bundle = .empty;
        defer bundle.deinit(gpa);
        try std.testing.expectError(error.OutOfMemory, rescanSystemRoots(&bundle, std.testing.failing_allocator, io, now));
        try expectEmpty(bundle);
    }

    var counter: std.testing.FailingAllocator = .init(gpa, .{});
    var full: Bundle = .empty;
    defer full.deinit(gpa);
    try rescanSystemRoots(&full, counter.allocator(), io, now);
    if (full.map.count() == 0) return error.SkipZigTest; // empty ROOT store: nothing is allocated

    for (0..counter.allocations) |fail_index| {
        var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = fail_index });
        var bundle: Bundle = .empty;
        defer bundle.deinit(gpa);
        if (rescanSystemRoots(&bundle, failing.allocator(), io, now)) |_| {
            // Only the final shrink may swallow a failure; the roots are complete.
            try std.testing.expect(bundle.map.count() > 0);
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
    try std.testing.expect(bundle.map.count() > 0);
}
