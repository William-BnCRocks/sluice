//! Build tool: derives the example's TLS client from the Zig standard library.
//!
//!     derive_tls_client <zig-lib>/std/crypto/tls/Client.zig <out>/Client.zig
//!
//! The stock `std.crypto.tls.Client` on Windows hands a chain that the caller's
//! `Certificate.Bundle` does not authorize to the operating system verifier,
//! then may replace the bundle with a rescan of the OS store. That makes
//! `--ca-file` roots non-exclusive. The derived copy adds
//! `Options.ca.bundle.allow_system_fallback` (default `true`, the stock
//! behavior); `false` rejects such a chain with `TlsCertificateNotVerified`
//! instead. Nothing else changes, and the rest of TLS still comes from `std`.
//!
//! Only audited sources are accepted: the input must match one of the SHA-256
//! digests below after CRLF is normalized to LF, and every edit must match
//! exactly once. Anything else fails the build, because exclusive roots could
//! not be established.

const std = @import("std");

const Sha256 = std.crypto.hash.sha2.Sha256;

/// Audited `lib/std/crypto/tls/Client.zig` sources (LF line endings).
const audited = [_]struct { sha256: []const u8, zig_versions: []const u8 }{
    .{
        .sha256 = "c6fbf80138bcf5cf5e46090294e94159815e2e175df56256679ddec87cf64d2c",
        .zig_versions = "0.17.0, 0.17.1",
    },
};

const Edit = struct { find: []const u8, replace: []const u8 };

const edits = [_]Edit{
    // Build as a standalone module rather than a file inside `std`.
    .{
        .find = "const std = @import(\"../../std.zig\");\n",
        .replace = "const std = @import(\"std\"); // sluice: was \"../../std.zig\"\n",
    },
    .{
        .find =
        \\            lock: *std.Io.RwLock,
        \\            bundle: *Certificate.Bundle,
        \\        },
        \\
        ,
        .replace =
        \\            lock: *std.Io.RwLock,
        \\            bundle: *Certificate.Bundle,
        \\            /// sluice: `false` makes `bundle` the only trust anchors. A chain it
        \\            /// does not authorize fails with `TlsCertificateNotVerified` instead
        \\            /// of going to the operating system verifier (Windows).
        \\            allow_system_fallback: bool = true,
        \\        },
        \\
        ,
    },
    // Do not collect the chain for the OS verifier when it will not be used.
    .{
        .find = "                        if (Certificate.Chain != void) {\n                            certs_decoder = certs;\n",
        .replace = "                        if (Certificate.Chain != void and\n" ++
            "                            (options.ca != .bundle or options.ca.bundle.allow_system_fallback)) // sluice\n" ++
            "                        {\n                            certs_decoder = certs;\n",
    },
    // Reject before `chain.verify` asks the OS or the bundle is rescanned.
    .{
        .find = "        .bundle => |ca| {\n            chain.verify(options.realtime_now)",
        .replace = "        .bundle => |ca| {\n" ++
            "            if (!ca.allow_system_fallback) return error.TlsCertificateNotVerified; // sluice\n" ++
            "            chain.verify(options.realtime_now)",
    },
};

const license_header =
    \\// Derived from Zig's lib/std/crypto/tls/Client.zig (Zig {s}, sha256 {s})
    \\// by examples/core-https/derive_tls_client.zig in Sluice. Changed lines are
    \\// marked "sluice". Original license:
    \\//
    \\// The MIT License (Expat)
    \\//
    \\// Copyright (c) Zig contributors
    \\//
    \\// Permission is hereby granted, free of charge, to any person obtaining a copy
    \\// of this software and associated documentation files (the "Software"), to deal
    \\// in the Software without restriction, including without limitation the rights
    \\// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    \\// copies of the Software, and to permit persons to whom the Software is
    \\// furnished to do so, subject to the following conditions:
    \\//
    \\// The above copyright notice and this permission notice shall be included in
    \\// all copies or substantial portions of the Software.
    \\//
    \\// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    \\// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    \\// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    \\// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    \\// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    \\// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    \\// THE SOFTWARE.
    \\
    \\
;

pub const DeriveError = error{ UnauditedSource, EditNotUnique } || std.mem.Allocator.Error;

/// Returns the derived source, owned by `gpa`. `diagnostic` receives the
/// normalized input digest so a failure can name it.
pub fn derive(gpa: std.mem.Allocator, source: []const u8, diagnostic: *[Sha256.digest_length * 2]u8) DeriveError![]u8 {
    const lf = try std.mem.replaceOwned(u8, gpa, source, "\r\n", "\n");
    defer gpa.free(lf);

    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(lf, &digest, .{});
    diagnostic.* = std.fmt.bytesToHex(digest, .lower);
    const versions = for (audited) |a| {
        if (std.mem.eql(u8, a.sha256, diagnostic)) break a.zig_versions;
    } else return error.UnauditedSource;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try out.print(gpa, license_header, .{ versions, diagnostic });
    var rest = lf;
    // Edits are listed in source order; each must occur exactly once.
    for (edits) |edit| {
        if (std.mem.count(u8, lf, edit.find) != 1) return error.EditNotUnique;
        const at = std.mem.indexOf(u8, rest, edit.find) orelse return error.EditNotUnique;
        try out.appendSlice(gpa, rest[0..at]);
        try out.appendSlice(gpa, edit.replace);
        rest = rest[at + edit.find.len ..];
    }
    try out.appendSlice(gpa, rest);
    return out.toOwnedSlice(gpa);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) {
        std.debug.print("usage: derive_tls_client <zig-lib>/std/crypto/tls/Client.zig <out.zig>\n", .{});
        std.process.exit(2);
    }
    const cwd = std.Io.Dir.cwd();
    const source = try cwd.readFileAlloc(io, args[1], gpa, .limited(1 << 20));
    defer gpa.free(source);

    var digest_hex: [Sha256.digest_length * 2]u8 = undefined;
    const derived = derive(gpa, source, &digest_hex) catch |err| {
        if (err == error.OutOfMemory) return err;
        std.debug.print(
            \\derive_tls_client: {t}: {s} (sha256 {s} after CRLF->LF) is not an audited
            \\std TLS client, so exclusive --ca-file roots cannot be established.
            \\Audit the source and add its digest to examples/core-https/derive_tls_client.zig.
            \\
        , .{ err, args[1], digest_hex });
        std.process.exit(1);
    };
    defer gpa.free(derived);
    try cwd.writeFile(io, .{ .sub_path = args[2], .data = derived });
}

test "unaudited sources are refused" {
    var hex: [Sha256.digest_length * 2]u8 = undefined;
    try std.testing.expectError(error.UnauditedSource, derive(std.testing.allocator, "const x = 1;\n", &hex));
    // A source that only contains the edit anchors is still not audited.
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(std.testing.allocator);
    for (edits) |edit| try text.appendSlice(std.testing.allocator, edit.find);
    try std.testing.expectError(error.UnauditedSource, derive(std.testing.allocator, text.items, &hex));
}

test "edits are ordered, distinct and add the fallback switch" {
    var at: usize = 0;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(std.testing.allocator);
    for (edits) |edit| try src.appendSlice(std.testing.allocator, edit.find);
    for (edits) |edit| {
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, src.items, edit.find));
        const pos = std.mem.indexOfPos(u8, src.items, at, edit.find).?;
        at = pos + edit.find.len;
        try std.testing.expect(std.mem.indexOf(u8, edit.replace, "sluice") != null);
    }
}
