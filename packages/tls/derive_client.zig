//! Derive a TLS client from an audited Zig source. Every certificate the
//! client parses, from the peer or from the trust anchor that ends the path, is
//! decoded and checked by `certificate_policy.zig` first, for an explicit CA
//! bundle and for the Windows system-root refresh alike. RSA handshake
//! signatures must be as long as the modulus, and Ed25519 server keys reach
//! the Ed25519 verifier the audited source already contains.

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
    .{
        .find = "const std = @import(\"../../std.zig\");",
        .replace =
        \\const std = @import("std");
        \\const policy = @import("certificate_policy"); // sluice
        \\const ip_identity = @import("ip_identity"); // sluice
        \\/// Loads the OS roots like `Certificate.Bundle.rescan`, without its Windows
        \\/// certificate context leak on error. Use it for `.ca = .bundle` system roots.
        \\pub const rescanSystemRoots = policy.rescanSystemRoots; // sluice
        ,
    },
    .{
        .find =
        \\        explicit: []const u8,
        \\    },
        ,
        .replace =
        \\        explicit: []const u8,
        \\        /// Verify an iPAddress subjectAltName holding exactly these 4 or 16
        \\        /// network-order bytes. No server_name is sent for an address.
        \\        ip_address: []const u8,
        \\    },
        ,
    },
    .{
        .find =
        \\            bundle: *Certificate.Bundle,
        \\        },
        ,
        .replace =
        \\            bundle: *Certificate.Bundle,
        \\            /// Permit Windows to obtain a missing system root before rechecking the bundle.
        \\            allow_system_fallback: bool = true, // sluice
        \\        },
        ,
    },
    .{
        .find = "        .no_verification => \"\",",
        .replace = "        .no_verification, .ip_address => \"\",",
    },
    .{
        .find = "        .no_verification => 0,",
        .replace = "        .no_verification, .ip_address => 0,",
    },
    .{
        .find = "        .no_verification => cleartext_header_buf",
        .replace = "        .no_verification, .ip_address => cleartext_header_buf",
    },
    .{
        .find = "    var cert_index: usize = 0;",
        .replace =
        \\    var cert_index: usize = 0;
        \\    var cert_path: policy.Path = .init(options.ca == .bundle, options.host == .explicit); // sluice
        ,
    },
    .{
        .find =
        \\                            const subject_cert: Certificate = .{
        \\                                .buffer = certd.buf,
        \\                                .index = @intCast(certd.idx),
        \\                            };
        \\                            const subject = try subject_cert.parse();
        ,
        .replace =
        \\                            // sluice: decode strictly and apply the path policy before std
        \\                            // parses this certificate on its own, isolated bytes.
        \\                            const subject = try cert_path.peer(certd.rest(), cert_index);
        ,
    },
    .{
        .find = ".explicit => try subject.verifyHostName(host),",
        .replace =
        \\.explicit => try subject.verifyHostName(host),
        \\                                    .ip_address => |ip| if (!ip_identity.matches(subject.subjectAltName(), ip))
        \\                                        return error.CertificateHostMismatch,
        ,
    },
    .{
        .find = "break :verify ca.bundle.verify(subject, now_sec);",
        .replace = "break :verify cert_path.verifyBundle(ca.bundle.*, subject, now_sec); // sluice",
    },
    .{
        .find =
        \\                        if (Certificate.Chain != void) {
        \\                            certs_decoder = certs;
        ,
        .replace =
        \\                        // sluice: the OS may only supply a missing root; the refreshed
        \\                        // bundle must then pass the same anchor policy.
        \\                        if (handshake_state == .certificate and Certificate.Chain != void and
        \\                            options.ca == .bundle and options.ca.bundle.allow_system_fallback)
        \\                        {
        \\                            if (cert_index == 0) return error.TlsCertificateNotVerified;
        \\                            certs_decoder = certs;
        ,
    },
    .{
        .find =
        \\                            }
        \\                        }
        \\
        \\                        cert_buf_index += 1;
        ,
        .replace =
        \\                            }
        \\                            try refreshAndVerify(&chain, &options, cert_path, prev_cert, now_sec); // sluice
        \\                            handshake_state = .trust_chain_established;
        \\                        }
        \\
        \\                        cert_buf_index += 1;
        ,
    },
    .{
        .find =
        \\                    .server_key_exchange => {
        \\                        if (tls_version != .tls_1_2) return error.TlsUnexpectedMessage;
        \\                        if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
        \\                        switch (handshake_state) {
        \\                            .trust_chain_established => {},
        \\                            .certificate => try tryDownloadRootCert(&chain, &options),
        ,
        .replace =
        \\                    .server_key_exchange => {
        \\                        if (tls_version != .tls_1_2) return error.TlsUnexpectedMessage;
        \\                        if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
        \\                        switch (handshake_state) {
        \\                            .trust_chain_established => {},
        \\                            .certificate => return error.TlsCertificateNotVerified, // sluice
        ,
    },
    .{
        .find =
        \\                    .certificate_verify => {
        \\                        if (tls_version != .tls_1_3) return error.TlsUnexpectedMessage;
        \\                        if (cipher_state != .handshake) return error.TlsUnexpectedMessage;
        \\                        switch (handshake_state) {
        \\                            .trust_chain_established => {},
        \\                            .certificate => try tryDownloadRootCert(&chain, &options),
        ,
        .replace =
        \\                    .certificate_verify => {
        \\                        if (tls_version != .tls_1_3) return error.TlsUnexpectedMessage;
        \\                        if (cipher_state != .handshake) return error.TlsUnexpectedMessage;
        \\                        switch (handshake_state) {
        \\                            .trust_chain_established => {},
        \\                            .certificate => return error.TlsCertificateNotVerified, // sluice
        ,
    },
    .{
        // The audited verifier below has an Ed25519 branch, but the stock key
        // category check rejects the scheme before reaching it.
        .find =
        \\            => .rsassa_pss,
        \\            else => return error.TlsBadSignatureScheme,
        ,
        .replace =
        \\            => .rsassa_pss,
        \\            .ed25519 => .curveEd25519, // sluice
        \\            else => return error.TlsBadSignatureScheme,
        ,
    },
    .{
        .find = "                        const sig = RsaSignature.fromBytes(modulus_len, encoded_sig);",
        .replace =
        \\                        // sluice: fromBytes copies without comparing lengths.
        \\                        if (!policy.rsaHandshakeSignature(modulus_len, encoded_sig.len)) return error.TlsBadRsaSignatureBitCount;
        \\                        const sig = RsaSignature.fromBytes(modulus_len, encoded_sig);
        ,
    },
    .{
        .find =
        \\fn tryDownloadRootCert(chain: *Certificate.Chain, options: *const Options) !void {
        \\    if (Certificate.Chain != void) switch (options.ca) {
        \\        else => {},
        \\        .bundle => |ca| {
        \\            chain.verify(options.realtime_now) catch |err| switch (err) {
        \\                error.Unexpected => return error.TlsCertificateNotVerified,
        \\                else => |e| return e,
        \\            };
        \\            var bundle: Certificate.Bundle = .empty;
        \\            defer bundle.deinit(ca.gpa);
        \\            if (bundle.rescan(ca.gpa, ca.io, options.realtime_now)) {
        \\                try ca.lock.lock(ca.io);
        \\                defer ca.lock.unlock(ca.io);
        \\                std.mem.swap(Certificate.Bundle, ca.bundle, &bundle);
        \\            } else |err| switch (err) {
        \\                error.Canceled => |e| return e,
        \\                else => {},
        \\            }
        \\            return; // the os has verified the certificate for us
        \\        },
        \\    };
        \\    return error.TlsCertificateNotVerified;
        \\}
        ,
        .replace =
        \\// sluice: replaces the stock root download, which trusted the OS verdict alone.
        \\fn refreshAndVerify(chain: *Certificate.Chain, options: *const Options, path: policy.Path, subject: Certificate.Parsed, now_sec: i64) !void {
        \\    if (Certificate.Chain == void) return error.TlsCertificateNotVerified;
        \\    const ca = options.ca.bundle;
        \\    chain.verify(options.realtime_now) catch |err| switch (err) {
        \\        error.Unexpected => return error.TlsCertificateNotVerified,
        \\        else => |e| return e,
        \\    };
        \\    var bundle: Certificate.Bundle = .empty;
        \\    defer bundle.deinit(ca.gpa);
        \\    rescanSystemRoots(&bundle, ca.gpa, ca.io, options.realtime_now) catch |err| switch (err) {
        \\        error.Canceled => return error.Canceled,
        \\        else => return error.TlsCertificateNotVerified,
        \\    };
        \\    path.verifyBundle(bundle, subject, now_sec) catch return error.TlsCertificateNotVerified;
        \\    try ca.lock.lock(ca.io);
        \\    defer ca.lock.unlock(ca.io);
        \\    std.mem.swap(Certificate.Bundle, ca.bundle, &bundle);
        \\}
        ,
    },
};

const license_header =
    \\// Derived from Zig's lib/std/crypto/tls/Client.zig (Zig {s}, sha256 {s})
    \\// by packages/tls/derive_client.zig in Sluice. Changed lines are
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
            \\Audit the source and add its digest to packages/tls/derive_client.zig.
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

test "all edits have distinct anchors" {
    var at: usize = 0;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(std.testing.allocator);
    for (edits) |edit| try src.appendSlice(std.testing.allocator, edit.find);
    for (edits) |edit| {
        try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, src.items, edit.find));
        const pos = std.mem.indexOfPos(u8, src.items, at, edit.find).?;
        at = pos + edit.find.len;
    }
}

test "the compiler's std client derives with a single guarded certificate path" {
    // build.zig provides the installed lib/std/crypto/tls/Client.zig under this name.
    const source = @embedFile("std_tls_client");
    var hex: [Sha256.digest_length * 2]u8 = undefined;
    const derived = try derive(std.testing.allocator, source, &hex);
    defer std.testing.allocator.free(derived);
    const count = struct {
        fn count(text: []const u8, needle: []const u8) usize {
            return std.mem.count(u8, text, needle);
        }
    }.count;
    // Peer certificates reach std only through the policy decoder.
    try std.testing.expectEqual(@as(usize, 1), count(source, ".parse()"));
    try std.testing.expectEqual(@as(usize, 0), count(derived, ".parse()"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "cert_path.peer(certd.rest(), cert_index)"));
    // The bundle and the refreshed system roots end the path through the same anchor check.
    try std.testing.expectEqual(@as(usize, 0), count(derived, "bundle.verify("));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "cert_path.verifyBundle(ca.bundle.*, subject, now_sec)"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "path.verifyBundle(bundle, subject, now_sec)"));
    // The Windows refresh loads roots through the shared loader, not stock rescan.
    try std.testing.expectEqual(@as(usize, 1), count(source, "bundle.rescan("));
    try std.testing.expectEqual(@as(usize, 0), count(derived, ".rescan("));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "pub const rescanSystemRoots = policy.rescanSystemRoots;"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "rescanSystemRoots(&bundle, ca.gpa, ca.io, options.realtime_now)"));
    // The OS verdict alone no longer establishes trust.
    try std.testing.expectEqual(@as(usize, 0), count(derived, "tryDownloadRootCert"));
    try std.testing.expectEqual(@as(usize, 0), count(derived, "the os has verified"));
    // Ed25519 server keys reach the one Ed25519 verifier the audited source has.
    try std.testing.expectEqual(@as(usize, 1), count(source, "inline .ed25519 => |comptime_scheme| {"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, ".ed25519 => .curveEd25519, // sluice"));
    // RSA handshake signatures are length-checked before the fixed-size copy.
    try std.testing.expectEqual(@as(usize, 1), count(derived, "RsaSignature.fromBytes("));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "if (!policy.rsaHandshakeSignature(modulus_len, encoded_sig.len))"));
}
