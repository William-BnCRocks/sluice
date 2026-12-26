//! Hello messages, extensions and signature rules of the derived TLS client.
//!
//! `derive_client.zig` makes the audited std client call this module for
//! everything it adds to the handshake: the ClientHello, a HelloRetryRequest,
//! version and application protocol negotiation, and the match between a
//! server key, a cipher suite and a signature scheme. The functions here do no
//! I/O and hold no state, so tests reach them without a connection.
//!
//! Every parser treats its input as hostile. Lengths are checked before use,
//! an extension the client did not offer fails the handshake where TLS 1.3
//! forbids it, and no extension may appear twice.

const std = @import("std");
const crypto = std.crypto;
const tls = crypto.tls;
const Io = std.Io;

pub const Error = error{
    TlsDecodeError,
    TlsIllegalParameter,
    /// The server chose TLS 1.2 or older although the caller requires more.
    TlsVersionBelowMinimum,
    /// The server chose an application protocol that was not offered.
    TlsAlpnMismatch,
};

pub const OfferError = error{
    /// A protocol name is empty, longer than 255 bytes or repeated, or the
    /// list needs more than `alpn_bytes_max`.
    InvalidAlpnProtocols,
    EmptySpkiPinSet,
    TooManySpkiPins,
    /// The server name is longer than any DNS name in a certificate.
    CertificateHostMismatch,
};

/// Oldest protocol version the client accepts.
pub const MinVersion = enum { tls_1_2, tls_1_3 };

/// Most encoded bytes of an offered protocol list, one length byte per name
/// included.
pub const alpn_bytes_max = 256;
/// Most SHA-256 public key pins of one connection.
pub const spki_pins_max = 16;
/// Largest HelloRetryRequest cookie that is echoed. RFC 8446 allows 64 KiB;
/// real cookies hold a transcript hash and a MAC.
pub const cookie_bytes_max = 4096;
pub const host_bytes_max = 255;

/// The part of the caller's options the server cannot influence.
pub fn checkOffer(host: []const u8, alpn: []const []const u8, spki_pins: ?[]const [32]u8) OfferError!void {
    if (host.len > host_bytes_max) return error.CertificateHostMismatch;
    if (spki_pins) |pins| {
        if (pins.len == 0) return error.EmptySpkiPinSet;
        if (pins.len > spki_pins_max) return error.TooManySpkiPins;
    }
    var total: usize = 0;
    for (alpn, 0..) |name, i| {
        if (name.len == 0 or name.len > 255) return error.InvalidAlpnProtocols;
        total += 1 + name.len;
        if (total > alpn_bytes_max) return error.InvalidAlpnProtocols;
        for (alpn[0..i]) |prior| if (std.mem.eql(u8, prior, name)) return error.InvalidAlpnProtocols;
    }
}

pub const KeyShareEntry = struct {
    group: tls.NamedGroup,
    key: []const u8,
};

/// Groups in `supported_groups`, in order of preference.
const groups = [_]tls.NamedGroup{ .x25519_ml_kem768, .secp256r1, .secp384r1, .x25519 };

const signature_schemes = [_]tls.SignatureScheme{
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .rsa_pkcs1_sha256,
    .rsa_pkcs1_sha384,
    .rsa_pkcs1_sha512,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
    .rsa_pss_pss_sha256,
    .rsa_pss_pss_sha384,
    .rsa_pss_pss_sha512,
    .rsa_pkcs1_sha1,
    .ed25519,
};

/// AES first where the build has hardware AES, as in std; see the measurements
/// in the audited source. An ECDSA suite precedes its RSA twin.
const cipher_suites = if (crypto.core.aes.has_hardware_support) [_]tls.CipherSuite{
    .AEGIS_128L_SHA256,
    .AEGIS_256_SHA512,
    .AES_128_GCM_SHA256,
    .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    .AES_256_GCM_SHA384,
    .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    .CHACHA20_POLY1305_SHA256,
    .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
} else [_]tls.CipherSuite{
    .CHACHA20_POLY1305_SHA256,
    .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    .AEGIS_128L_SHA256,
    .AEGIS_256_SHA512,
    .AES_128_GCM_SHA256,
    .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    .AES_256_GCM_SHA384,
    .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
};

const SuiteAuth = enum {
    /// TLS 1.3 suites do not name the signature algorithm.
    any,
    ecdsa,
    rsa,
};

fn suiteAuth(suite: tls.CipherSuite) ?SuiteAuth {
    return switch (suite) {
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        => .any,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        => .ecdsa,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        => .rsa,
        else => null,
    };
}

/// Room for any ClientHello that passed `checkOffer`, with a cookie of at most
/// `cookie_bytes_max` bytes. One record carries it.
pub const client_hello_max = 4096 + cookie_bytes_max;
comptime {
    std.debug.assert(client_hello_max <= tls.max_ciphertext_inner_record_len);
}

pub const ClientHello = struct {
    random: *const [32]u8,
    session_id: *const [32]u8,
    /// Empty to send no server_name.
    host: []const u8,
    alpn: []const []const u8,
    min_version: MinVersion,
    key_shares: []const KeyShareEntry,
    /// Echoed from a HelloRetryRequest; empty in the first ClientHello.
    cookie: []const u8 = "",

    /// Encodes the handshake message, its 4-byte header included. The caller
    /// has passed `host` and `alpn` to `checkOffer`.
    pub fn encode(self: ClientHello, buf: *[client_hello_max]u8) []const u8 {
        var out: Encoder = .{ .buf = buf };
        out.int(u8, @backingInt(tls.HandshakeType.client_hello));
        const message = out.begin(u24);
        out.int(u16, @backingInt(tls.ProtocolVersion.tls_1_2));
        out.bytes(self.random);
        out.int(u8, self.session_id.len);
        out.bytes(self.session_id);
        const suites = out.begin(u16);
        for (cipher_suites) |suite| {
            if (self.min_version == .tls_1_2 or suiteAuth(suite) == .any) out.int(u16, @backingInt(suite));
        }
        out.end(u16, suites);
        out.int(u8, 1);
        out.int(u8, @backingInt(tls.CompressionMethod.null));

        const extensions = out.begin(u16);
        {
            const ext = out.extension(.supported_versions);
            const list = out.begin(u8);
            out.int(u16, @backingInt(tls.ProtocolVersion.tls_1_3));
            if (self.min_version == .tls_1_2) out.int(u16, @backingInt(tls.ProtocolVersion.tls_1_2));
            out.end(u8, list);
            out.end(u16, ext);
        }
        {
            const ext = out.extension(.signature_algorithms);
            const list = out.begin(u16);
            for (signature_schemes) |scheme| out.int(u16, @backingInt(scheme));
            out.end(u16, list);
            out.end(u16, ext);
        }
        {
            const ext = out.extension(.supported_groups);
            const list = out.begin(u16);
            for (groups) |group| out.int(u16, @backingInt(group));
            out.end(u16, list);
            out.end(u16, ext);
        }
        {
            const ext = out.extension(.psk_key_exchange_modes);
            const list = out.begin(u8);
            out.int(u8, @backingInt(tls.PskKeyExchangeMode.psk_dhe_ke));
            out.end(u8, list);
            out.end(u16, ext);
        }
        {
            const ext = out.extension(.key_share);
            const list = out.begin(u16);
            for (self.key_shares) |share| {
                out.int(u16, @backingInt(share.group));
                out.vector(u16, share.key);
            }
            out.end(u16, list);
            out.end(u16, ext);
        }
        if (self.cookie.len != 0) {
            const ext = out.extension(.cookie);
            out.vector(u16, self.cookie);
            out.end(u16, ext);
        }
        if (self.alpn.len != 0) {
            const ext = out.extension(.application_layer_protocol_negotiation);
            const list = out.begin(u16);
            for (self.alpn) |name| out.vector(u8, name);
            out.end(u16, list);
            out.end(u16, ext);
        }
        if (self.host.len != 0) {
            const ext = out.extension(.server_name);
            const list = out.begin(u16);
            out.int(u8, 0); // host_name
            out.vector(u16, self.host);
            out.end(u16, list);
            out.end(u16, ext);
        }
        out.end(u16, extensions);
        out.end(u24, message);
        return buf[0..out.len];
    }
};

/// Writes only lengths and values chosen by this client, inside a buffer
/// sized for the largest of them.
const Encoder = struct {
    buf: []u8,
    len: usize = 0,

    fn bytes(self: *Encoder, data: []const u8) void {
        @memcpy(self.buf[self.len..][0..data.len], data);
        self.len += data.len;
    }

    fn int(self: *Encoder, comptime T: type, value: T) void {
        self.bytes(&tls.int(T, value));
    }

    fn vector(self: *Encoder, comptime Len: type, data: []const u8) void {
        self.int(Len, @intCast(data.len));
        self.bytes(data);
    }

    fn begin(self: *Encoder, comptime Len: type) usize {
        self.int(Len, 0);
        return self.len;
    }

    fn end(self: *Encoder, comptime Len: type, start: usize) void {
        const encoded = tls.int(Len, @intCast(self.len - start));
        self.buf[start - encoded.len ..][0..encoded.len].* = encoded;
    }

    fn extension(self: *Encoder, kind: tls.ExtensionType) usize {
        self.int(u16, @backingInt(kind));
        return self.begin(u16);
    }
};

const Cursor = struct {
    rest: []const u8,

    fn bytes(self: *Cursor, len: usize) error{TlsDecodeError}![]const u8 {
        if (len > self.rest.len) return error.TlsDecodeError;
        defer self.rest = self.rest[len..];
        return self.rest[0..len];
    }

    fn int(self: *Cursor, comptime T: type) error{TlsDecodeError}!T {
        return std.mem.readInt(T, (try self.bytes(@divExact(@bitSizeOf(T), 8)))[0..@divExact(@bitSizeOf(T), 8)], .big);
    }

    fn vector(self: *Cursor, comptime Len: type) error{TlsDecodeError}!Cursor {
        return .{ .rest = try self.bytes(try self.int(Len)) };
    }

    fn finish(self: Cursor) error{TlsDecodeError}!void {
        if (self.rest.len != 0) return error.TlsDecodeError;
    }
};

pub const ServerHello = struct {
    random: [32]u8,
    /// This is a HelloRetryRequest.
    retry: bool,
    /// `.tls_1_2` or `.tls_1_3`.
    version: tls.ProtocolVersion,
    cipher_suite: tls.CipherSuite,
    /// TLS 1.3 only. The key is empty in a HelloRetryRequest.
    key_share: ?KeyShareEntry = null,
    /// HelloRetryRequest only, at most `cookie_bytes_max` bytes.
    cookie: []const u8 = "",
    /// TLS 1.2 only: an entry of the offered list.
    alpn: ?[]const u8 = null,

    pub const Offer = struct {
        session_id: *const [32]u8,
        alpn: []const []const u8,
        min_version: MinVersion,
    };

    /// Parses a message body. Key share and cookie point into it.
    pub fn parse(body: []const u8, offer: Offer) Error!ServerHello {
        var in: Cursor = .{ .rest = body };
        const legacy_version = try in.int(u16);
        const random = (try in.bytes(32))[0..32].*;
        const session_id = (try in.vector(u8)).rest;
        const cipher_suite: tls.CipherSuite = @fromBackingInt(try in.int(u16));
        const compression = try in.int(u8);
        // TLS 1.2 may leave the extension block out.
        var list: Cursor = if (in.rest.len == 0) in else try in.vector(u16);
        try in.finish();
        if (legacy_version != @backingInt(tls.ProtocolVersion.tls_1_2)) {
            // Newer versions are only ever chosen with supported_versions.
            return if (legacy_version < @backingInt(tls.ProtocolVersion.tls_1_2)) error.TlsVersionBelowMinimum else error.TlsIllegalParameter;
        }
        if (compression != 0) return error.TlsIllegalParameter;

        var hello: ServerHello = .{
            .random = random,
            .retry = std.mem.eql(u8, &random, &tls.hello_retry_request_sequence),
            .version = .tls_1_2,
            .cipher_suite = cipher_suite,
        };
        var version: ?u16 = null;
        var key_share: ?Cursor = null;
        var cookie: ?Cursor = null;
        var alpn: ?Cursor = null;
        var other = false;
        while (list.rest.len != 0) {
            const kind: tls.ExtensionType = @fromBackingInt(try list.int(u16));
            const data = try list.vector(u16);
            switch (kind) {
                .supported_versions => {
                    if (version != null) return error.TlsIllegalParameter;
                    var value = data;
                    version = try value.int(u16);
                    try value.finish();
                },
                .key_share => {
                    if (key_share != null) return error.TlsIllegalParameter;
                    key_share = data;
                },
                .cookie => {
                    if (cookie != null) return error.TlsIllegalParameter;
                    cookie = data;
                },
                .application_layer_protocol_negotiation => {
                    if (alpn != null) return error.TlsIllegalParameter;
                    alpn = data;
                },
                else => other = true,
            }
        }

        if (version) |chosen| {
            // The extension exists only to choose TLS 1.3 (RFC 8446 4.2.1).
            if (chosen != @backingInt(tls.ProtocolVersion.tls_1_3)) return error.TlsIllegalParameter;
            hello.version = .tls_1_3;
            if (!std.mem.eql(u8, session_id, offer.session_id)) return error.TlsIllegalParameter;
            if (suiteAuth(cipher_suite) != .any) return error.TlsIllegalParameter;
            // Anything else belongs in EncryptedExtensions or was not offered.
            if (other or alpn != null) return error.TlsIllegalParameter;
            if (key_share) |share| {
                var value = share;
                const group: tls.NamedGroup = @fromBackingInt(try value.int(u16));
                hello.key_share = .{ .group = group, .key = if (hello.retry) "" else (try value.vector(u16)).rest };
                try value.finish();
            }
            if (cookie) |encoded| {
                if (!hello.retry) return error.TlsIllegalParameter;
                var value = encoded;
                hello.cookie = (try value.vector(u16)).rest;
                try value.finish();
                if (hello.cookie.len == 0) return error.TlsDecodeError;
                if (hello.cookie.len > cookie_bytes_max) return error.TlsIllegalParameter;
            }
            if (!hello.retry and hello.key_share == null) return error.TlsIllegalParameter;
            return hello;
        }

        if (hello.retry) return error.TlsIllegalParameter;
        if (offer.min_version == .tls_1_3) return error.TlsVersionBelowMinimum;
        // A server that supports TLS 1.3 marks its random when it chooses an
        // older version, and the signature covers the random. The client always
        // offers 1.3, so the mark means that somebody removed that offer.
        if (std.mem.eql(u8, random[24..31], "DOWNGRD") and random[31] <= 1) return error.TlsIllegalParameter;
        switch (suiteAuth(cipher_suite) orelse return error.TlsIllegalParameter) {
            .ecdsa, .rsa => {},
            .any => return error.TlsIllegalParameter,
        }
        if (key_share != null or cookie != null) return error.TlsIllegalParameter;
        // Other extensions are ignored: servers of this age do not agree on
        // which of them need an offer, and none of them changes this client.
        if (alpn) |data| hello.alpn = try selectedProtocol(data, offer.alpn);
        return hello;
    }

    /// The key shares for the second ClientHello after this HelloRetryRequest:
    /// the requested one alone, or the first ones again when the server only
    /// sent a cookie. `available` has a share for every offered group and
    /// `sent` those of the first ClientHello.
    pub fn retryShares(
        self: ServerHello,
        available: []const KeyShareEntry,
        sent: []const KeyShareEntry,
    ) error{TlsIllegalParameter}![]const KeyShareEntry {
        std.debug.assert(self.retry);
        const requested = self.key_share orelse {
            // Without a cookie either, the second hello would repeat the first.
            return if (self.cookie.len == 0) error.TlsIllegalParameter else sent;
        };
        if (findShare(sent, requested.group) != null) return error.TlsIllegalParameter;
        const i = findShare(available, requested.group) orelse return error.TlsIllegalParameter;
        return available[i..][0..1];
    }
};

/// Index of the share for `group`.
pub fn findShare(shares: []const KeyShareEntry, group: tls.NamedGroup) ?usize {
    for (shares, 0..) |share, i| if (share.group == group) return i;
    return null;
}

/// ALPN answers hold exactly one of the offered names (RFC 7301 3.1).
/// Returns the caller's copy of the name.
fn selectedProtocol(data: Cursor, offered: []const []const u8) Error![]const u8 {
    if (offered.len == 0) return error.TlsAlpnMismatch;
    var in = data;
    var list = try in.vector(u16);
    try in.finish();
    const name = (try list.vector(u8)).rest;
    try list.finish();
    if (name.len == 0) return error.TlsDecodeError;
    for (offered) |candidate| if (std.mem.eql(u8, candidate, name)) return candidate;
    return error.TlsAlpnMismatch;
}

/// Parses an EncryptedExtensions body and returns the negotiated protocol.
/// Only answers to extensions of the ClientHello are allowed.
pub fn encryptedExtensions(body: []const u8, alpn: []const []const u8, server_name_sent: bool) Error!?[]const u8 {
    var in: Cursor = .{ .rest = body };
    var list = try in.vector(u16);
    try in.finish();
    var protocol: ?[]const u8 = null;
    var server_name = false;
    var supported_groups = false;
    while (list.rest.len != 0) {
        const kind: tls.ExtensionType = @fromBackingInt(try list.int(u16));
        const data = try list.vector(u16);
        switch (kind) {
            .application_layer_protocol_negotiation => {
                if (protocol != null) return error.TlsIllegalParameter;
                protocol = try selectedProtocol(data, alpn);
            },
            .server_name => {
                if (server_name or !server_name_sent) return error.TlsIllegalParameter;
                server_name = true;
                try data.finish();
            },
            // The server's preference for later connections.
            .supported_groups => {
                if (supported_groups) return error.TlsIllegalParameter;
                supported_groups = true;
            },
            else => return error.TlsIllegalParameter,
        }
    }
    return protocol;
}

/// Whether a server holding `key` may sign with `scheme` in this connection.
/// The scheme must have been offered, fit the key and be legal in the protocol
/// version, and a TLS 1.2 suite fixes the key type.
pub fn signatureAllowed(
    version: tls.ProtocolVersion,
    suite: tls.CipherSuite,
    key: crypto.Certificate.Parsed.PubKeyAlgo,
    scheme: tls.SignatureScheme,
) bool {
    if (std.mem.indexOfScalar(tls.SignatureScheme, &signature_schemes, scheme) == null) return false;
    const auth = suiteAuth(suite) orelse return false;
    if ((version == .tls_1_3) != (auth == .any)) return false;
    return switch (key) {
        .X9_62_id_ecPublicKey => |curve| auth != .rsa and switch (scheme) {
            // TLS 1.3 ties each scheme to a curve; in TLS 1.2 it only names
            // the hash (RFC 8446 4.2.3).
            .ecdsa_secp256r1_sha256 => curve == .X9_62_prime256v1 or (version == .tls_1_2 and curve == .secp384r1),
            .ecdsa_secp384r1_sha384 => curve == .secp384r1 or (version == .tls_1_2 and curve == .X9_62_prime256v1),
            else => false,
        },
        // RFC 8422 5.1.1 pairs Ed25519 keys with the ECDSA suites.
        .curveEd25519 => auth != .rsa and scheme == .ed25519,
        .rsaEncryption => auth != .ecdsa and switch (scheme) {
            .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => true,
            // TLS 1.3 allows these in certificates only (RFC 8446 4.4.3).
            .rsa_pkcs1_sha1, .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512 => version == .tls_1_2,
            else => false,
        },
        .rsassa_pss => auth != .ecdsa and switch (scheme) {
            .rsa_pss_pss_sha256, .rsa_pss_pss_sha384, .rsa_pss_pss_sha512 => true,
            else => false,
        },
    };
}

const testing = std.testing;

fn testHello() ClientHello {
    return .{
        .random = &@splat(1),
        .session_id = &@splat(2),
        .host = "example.test",
        .alpn = &.{ "h2", "http/1.1" },
        .min_version = .tls_1_2,
        .key_shares = &.{ .{ .group = .secp256r1, .key = "abc" }, .{ .group = .x25519, .key = "de" } },
    };
}

test "a ClientHello has exact lengths and only the suites and versions it accepts" {
    var buf: [client_hello_max]u8 = undefined;
    for ([_]MinVersion{ .tls_1_2, .tls_1_3 }) |min_version| {
        var hello = testHello();
        hello.min_version = min_version;
        var in: Cursor = .{ .rest = hello.encode(&buf) };
        try testing.expectEqual(@as(u8, 1), try in.int(u8));
        var body = try in.vector(u24);
        try in.finish();
        try testing.expectEqual(@as(u16, 0x0303), try body.int(u16));
        try testing.expectEqualSlices(u8, hello.random, try body.bytes(32));
        try testing.expectEqualSlices(u8, hello.session_id, (try body.vector(u8)).rest);
        var suites = try body.vector(u16);
        try testing.expectEqual(@as(usize, if (min_version == .tls_1_2) 22 else 10), suites.rest.len);
        while (suites.rest.len != 0) {
            const suite: tls.CipherSuite = @fromBackingInt(try suites.int(u16));
            if (min_version == .tls_1_3) try testing.expectEqual(SuiteAuth.any, suiteAuth(suite).?);
        }
        try testing.expectEqualSlices(u8, "\x01\x00", try body.bytes(2));
        // The extension block does not depend on the CPU, so every build mode
        // must encode exactly these bytes.
        var digest: [32]u8 = undefined;
        crypto.hash.sha2.Sha256.hash(body.rest, &digest, .{});
        var expected: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected, switch (min_version) {
            .tls_1_2 => "ba1f15f146d4019595e0be95e814a72c7d9369032ad3490de9fb990709d053c3",
            .tls_1_3 => "9a9c148106e1bdc54900cffcd34434c2ac3ea07ebd75038bf0eed0d5eebc4c88",
        });
        try testing.expectEqualSlices(u8, &expected, &digest);
        var extensions = try body.vector(u16);
        try body.finish();
        const versions = if (min_version == .tls_1_2) "\x00\x2b\x00\x05\x04\x03\x04\x03\x03" else "\x00\x2b\x00\x03\x02\x03\x04";
        try testing.expectEqualSlices(u8, versions, extensions.rest[0..versions.len]);
        const tail = "\x00\x33\x00\x0f\x00\x0d\x00\x17\x00\x03abc\x00\x1d\x00\x02de" ++
            "\x00\x10\x00\x0e\x00\x0c\x02h2\x08http/1.1" ++ "\x00\x00\x00\x11\x00\x0f\x00\x00\x0cexample.test";
        try testing.expect(std.mem.endsWith(u8, extensions.rest, tail));
        while (extensions.rest.len != 0) {
            _ = try extensions.int(u16);
            _ = try extensions.vector(u16);
        }
    }
}

test "the largest accepted offer fits the ClientHello buffer" {
    var buf: [client_hello_max]u8 = undefined;
    const name: [255]u8 = @splat('a');
    const alpn = [_][]const u8{&name};
    try checkOffer(&name, &alpn, null);
    const hello: ClientHello = .{
        .random = &@splat(1),
        .session_id = &@splat(2),
        .host = &name,
        .alpn = &alpn,
        .min_version = .tls_1_2,
        // More than the derived client ever sends: a key for every group.
        .key_shares = &.{
            .{ .group = .x25519_ml_kem768, .key = &@as([1216]u8, @splat(0)) },
            .{ .group = .secp256r1, .key = &@as([65]u8, @splat(0)) },
            .{ .group = .secp384r1, .key = &@as([97]u8, @splat(0)) },
            .{ .group = .x25519, .key = &@as([32]u8, @splat(0)) },
        },
        .cookie = &@as([cookie_bytes_max]u8, @splat(0)),
    };
    const encoded = hello.encode(&buf);
    try testing.expect(encoded.len > cookie_bytes_max and encoded.len < client_hello_max);
}

test "offers outside the limits are refused" {
    const name: [256]u8 = @splat('a');
    const digest: [32]u8 = @splat(0);
    try checkOffer("example.test", &.{ "h2", "http/1.1" }, &.{digest});
    try testing.expectError(error.CertificateHostMismatch, checkOffer(&name, &.{}, null));
    for ([_][]const []const u8{ &.{""}, &.{ "h2", "" }, &.{&name}, &.{ "h2", "h2" }, &.{ name[0..128], name[0..127] ++ "b" } }) |alpn|
        try testing.expectError(error.InvalidAlpnProtocols, checkOffer("", alpn, null));
    try testing.expectError(error.EmptySpkiPinSet, checkOffer("", &.{}, &.{}));
    try checkOffer("", &.{}, &@as([spki_pins_max][32]u8, @splat(digest)));
    try testing.expectError(error.TooManySpkiPins, checkOffer("", &.{}, &@as([spki_pins_max + 1][32]u8, @splat(digest))));
}

const test_offer: ServerHello.Offer = .{ .session_id = &@splat(2), .alpn = &.{ "h2", "http/1.1" }, .min_version = .tls_1_2 };

fn testServerHello(comptime version: *const [2]u8, comptime suite: tls.CipherSuite, comptime compression: u8, comptime extensions: []const u8) []const u8 {
    return comptime version ++ @as([32]u8, @splat(7)) ++ "\x20" ++ @as([32]u8, @splat(2)) ++
        tls.int(u16, @backingInt(suite)) ++ [1]u8{compression} ++ tls.int(u16, extensions.len) ++ extensions;
}

const test_v13 = "\x00\x2b\x00\x02\x03\x04";
const test_share = "\x00\x33\x00\x07\x00\x1d\x00\x03key";

test "a ServerHello chooses among the offered versions and suites" {
    const hello = comptime testServerHello("\x03\x03", .AES_128_GCM_SHA256, 0, test_v13 ++ test_share);
    const got: ServerHello = try .parse(hello, test_offer);
    try testing.expectEqual(tls.ProtocolVersion.tls_1_3, got.version);
    try testing.expect(!got.retry and got.alpn == null and got.cookie.len == 0);
    try testing.expectEqual(tls.NamedGroup.x25519, got.key_share.?.group);
    try testing.expectEqualStrings("key", got.key_share.?.key);
    const without_extensions = 2 + 32 + 33 + 3;
    for (0..hello.len) |len| {
        const expected: Error = if (len == without_extensions) error.TlsIllegalParameter else error.TlsDecodeError;
        try testing.expectError(expected, ServerHello.parse(hello[0..len], test_offer));
    }
    try testing.expectError(error.TlsDecodeError, ServerHello.parse(hello ++ "\x00", test_offer));

    const old = testServerHello("\x03\x03", .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0, "\x00\x10\x00\x05\x00\x03\x02h2\x00\x17\x00\x00");
    const got_old: ServerHello = try .parse(old, test_offer);
    try testing.expectEqual(tls.ProtocolVersion.tls_1_2, got_old.version);
    try testing.expectEqualStrings("h2", got_old.alpn.?);
    // No extension block at all.
    _ = try ServerHello.parse(old[0..without_extensions], test_offer);
    var strict = test_offer;
    strict.min_version = .tls_1_3;
    _ = try ServerHello.parse(hello, strict);
    try testing.expectError(error.TlsVersionBelowMinimum, ServerHello.parse(old, strict));

    const illegal = error.TlsIllegalParameter;
    const suite13 = tls.CipherSuite.AES_128_GCM_SHA256;
    const suite12 = tls.CipherSuite.ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    for ([_]struct { Error, []const u8 }{
        .{ illegal, testServerHello("\x03\x04", suite13, 0, test_share) }, // 1.3 without the extension
        .{ illegal, testServerHello("\x03\x04", suite13, 0, test_v13 ++ test_share) },
        .{ error.TlsVersionBelowMinimum, testServerHello("\x03\x02", suite12, 0, "") },
        .{ error.TlsVersionBelowMinimum, testServerHello("\x03\x00", suite12, 0, "") },
        .{ illegal, testServerHello("\x03\x03", suite13, 1, test_v13 ++ test_share) }, // compression
        .{ illegal, testServerHello("\x03\x03", suite12, 1, "") },
        .{ illegal, testServerHello("\x03\x03", suite12, 0, test_v13 ++ test_share) }, // suite of the other version
        .{ illegal, testServerHello("\x03\x03", suite13, 0, "") },
        .{ illegal, testServerHello("\x03\x03", .AES_128_CCM_SHA256, 0, test_v13 ++ test_share) }, // not offered
        .{ illegal, testServerHello("\x03\x03", .ECDHE_RSA_WITH_AES_128_CBC_SHA, 0, "") },
        .{ illegal, testServerHello("\x03\x03", suite12, 0, "\x00\x2b\x00\x02\x03\x03") }, // 1.2 through the extension
        .{ illegal, testServerHello("\x03\x03", suite13, 0, test_v13) }, // no key share
        .{ illegal, testServerHello("\x03\x03", suite13, 0, test_v13 ++ test_v13 ++ test_share) },
        .{ illegal, testServerHello("\x03\x03", suite13, 0, test_v13 ++ test_share ++ test_share) },
        .{ illegal, testServerHello("\x03\x03", suite13, 0, test_v13 ++ test_share ++ "\x00\x2c\x00\x03\x00\x01c") }, // cookie
        .{ illegal, testServerHello("\x03\x03", suite13, 0, test_v13 ++ test_share ++ "\x00\x10\x00\x05\x00\x03\x02h2") }, // belongs in EncryptedExtensions
        .{ illegal, testServerHello("\x03\x03", suite13, 0, test_v13 ++ test_share ++ "\x00\x29\x00\x02\x00\x00") }, // PSK never offered
        .{ illegal, testServerHello("\x03\x03", suite12, 0, test_share) },
        .{ illegal, testServerHello("\x03\x03", suite12, 0, "\x00\x2c\x00\x03\x00\x01c") },
        .{ illegal, testServerHello("\x03\x03", suite12, 0, "\x00\x10\x00\x05\x00\x03\x02h2\x00\x10\x00\x05\x00\x03\x02h2") },
        .{ error.TlsDecodeError, testServerHello("\x03\x03", suite13, 0, "\x00\x2b\x00\x03\x03\x04\x00" ++ test_share) },
        .{ error.TlsDecodeError, testServerHello("\x03\x03", suite13, 0, test_v13 ++ "\x00\x33\x00\x08\x00\x1d\x00\x03key!") },
    }) |case| try testing.expectError(case[0], ServerHello.parse(case[1], test_offer));

    // The session ID is an echo in TLS 1.3 and the server's own in TLS 1.2.
    var other = test_offer;
    other.session_id = &@splat(3);
    try testing.expectError(illegal, ServerHello.parse(hello, other));
    _ = try ServerHello.parse(old, other);
}

test "EncryptedExtensions answer only what was offered" {
    const h2 = "\x00\x10\x00\x05\x00\x03\x02h2";
    const sni = "\x00\x00\x00\x00";
    const alpn = [_][]const u8{ "h2", "http/1.1" };
    try testing.expectEqual(null, try encryptedExtensions("\x00\x00", &alpn, true));
    const all = "\x00\x15" ++ sni ++ h2 ++ "\x00\x0a\x00\x04\x00\x02\x00\x1d";
    try testing.expectEqualStrings("h2", (try encryptedExtensions(all, &alpn, true)).?);
    for (0..all.len) |len| try testing.expectError(error.TlsDecodeError, encryptedExtensions(all[0..len], &alpn, true));
    try testing.expectError(error.TlsDecodeError, encryptedExtensions("\x00\x00\x00", &alpn, true));
    try testing.expectError(error.TlsIllegalParameter, encryptedExtensions("\x00\x04" ++ sni, &alpn, false));
    try testing.expectError(error.TlsIllegalParameter, encryptedExtensions("\x00\x08" ++ sni ++ sni, &alpn, true));
    try testing.expectError(error.TlsDecodeError, encryptedExtensions("\x00\x05\x00\x00\x00\x01x", &alpn, true));
    try testing.expectError(error.TlsIllegalParameter, encryptedExtensions("\x00\x10\x00\x0a\x00\x04\x00\x02\x00\x1d\x00\x0a\x00\x04\x00\x02\x00\x1d", &alpn, true));
    try testing.expectError(error.TlsIllegalParameter, encryptedExtensions("\x00\x12" ++ h2 ++ h2, &alpn, true));
    try testing.expectError(error.TlsAlpnMismatch, encryptedExtensions("\x00\x09" ++ h2, &.{}, true));
    try testing.expectError(error.TlsAlpnMismatch, encryptedExtensions("\x00\x09" ++ h2, &.{"http/1.1"}, true));
    // status_request, early_data and an unknown extension.
    for ([_][]const u8{ "\x00\x04\x00\x05\x00\x00", "\x00\x04\x00\x2a\x00\x00", "\x00\x04\xaa\xaa\x00\x00" }) |unsolicited|
        try testing.expectError(error.TlsIllegalParameter, encryptedExtensions(unsolicited, &alpn, true));
    // ALPN bodies: empty, no name, empty name, two names, wrong list length.
    for ([_][]const u8{ "", "\x00\x00", "\x00\x01\x00", "\x00\x06\x02h2\x02h2", "\x00\x04\x02h2", "\x00\x03\x03h2", "\x00\x03\x02h2\x00" }) |body| {
        try testing.expectError(error.TlsDecodeError, selectedProtocol(.{ .rest = body }, &alpn));
    }
}

test "signature schemes fit the key, the suite and the version" {
    const Key = crypto.Certificate.Parsed.PubKeyAlgo;
    const p256: Key = .{ .X9_62_id_ecPublicKey = .X9_62_prime256v1 };
    const p384: Key = .{ .X9_62_id_ecPublicKey = .secp384r1 };
    const keys = [_]Key{ p256, p384, .{ .X9_62_id_ecPublicKey = .secp521r1 }, .curveEd25519, .rsaEncryption, .rsassa_pss };
    const suite13 = tls.CipherSuite.AES_128_GCM_SHA256;
    const ecdsa = tls.CipherSuite.ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    const rsa = tls.CipherSuite.ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    const Allowed = struct { tls.ProtocolVersion, tls.CipherSuite, Key, []const tls.SignatureScheme };
    const allowed = [_]Allowed{
        .{ .tls_1_3, suite13, p256, &.{.ecdsa_secp256r1_sha256} },
        .{ .tls_1_3, suite13, p384, &.{.ecdsa_secp384r1_sha384} },
        .{ .tls_1_3, suite13, .curveEd25519, &.{.ed25519} },
        .{ .tls_1_3, suite13, .rsaEncryption, &.{ .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 } },
        .{ .tls_1_3, suite13, .rsassa_pss, &.{ .rsa_pss_pss_sha256, .rsa_pss_pss_sha384, .rsa_pss_pss_sha512 } },
        .{ .tls_1_2, ecdsa, p256, &.{ .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 } },
        .{ .tls_1_2, ecdsa, p384, &.{ .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 } },
        .{ .tls_1_2, ecdsa, .curveEd25519, &.{.ed25519} },
        .{ .tls_1_2, rsa, .rsaEncryption, &.{ .rsa_pkcs1_sha1, .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512, .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 } },
        .{ .tls_1_2, rsa, .rsassa_pss, &.{ .rsa_pss_pss_sha256, .rsa_pss_pss_sha384, .rsa_pss_pss_sha512 } },
    };
    const schemes = comptime std.enums.values(tls.SignatureScheme) ++ [_]tls.SignatureScheme{@fromBackingInt(0xfafa)};
    for ([_]tls.ProtocolVersion{ .tls_1_2, .tls_1_3 }) |version| {
        for ([_]tls.CipherSuite{ suite13, ecdsa, rsa, .AES_128_CCM_SHA256 }) |suite| for (keys) |key| for (schemes) |scheme| {
            const expected = for (allowed) |row| {
                if (row[0] == version and row[1] == suite and std.meta.eql(row[2], key) and
                    std.mem.indexOfScalar(tls.SignatureScheme, row[3], scheme) != null) break true;
            } else false;
            try testing.expectEqual(expected, signatureAllowed(version, suite, key, scheme));
            if (expected) try testing.expect(std.mem.indexOfScalar(tls.SignatureScheme, &signature_schemes, scheme) != null);
        };
    }
}

test "damaged messages never read out of bounds and give the same result every time" {
    const retry = comptime blk: {
        var hello = testServerHello("\x03\x03", .AES_128_GCM_SHA256, 0, test_v13 ++ "\x00\x33\x00\x02\x00\x18" ++ "\x00\x2c\x00\x05\x00\x03abc")[0..].*;
        hello[2..34].* = tls.hello_retry_request_sequence;
        break :blk hello;
    };
    const seeds = [_][]const u8{
        comptime testServerHello("\x03\x03", .AES_128_GCM_SHA256, 0, test_v13 ++ test_share),
        comptime testServerHello("\x03\x03", .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0, "\x00\x10\x00\x05\x00\x03\x02h2\x00\x17\x00\x00"),
        &retry,
        "\x00\x15\x00\x00\x00\x00\x00\x10\x00\x05\x00\x03\x02h2\x00\x0a\x00\x04\x00\x02\x00\x1d",
    };
    const shares = [_]KeyShareEntry{ .{ .group = .x25519, .key = "a" }, .{ .group = .secp384r1, .key = "b" } };
    var outcome: crypto.hash.sha2.Sha256 = .init(.{});
    var accepted: usize = 0;
    var prng: std.Random.DefaultPrng = .init(0x746c73);
    const random = prng.random();
    var buf: [128]u8 = undefined;
    for (0..20_000) |i| {
        const seed = seeds[i % seeds.len];
        const message = buf[0..seed.len];
        @memcpy(message, seed);
        for (0..random.uintAtMost(usize, 3)) |_| message[random.uintLessThan(usize, message.len)] = random.int(u8);
        const cut = message[0..if (random.boolean()) message.len else random.uintAtMost(usize, message.len)];
        if (i % seeds.len == 3) {
            if (encryptedExtensions(cut, test_offer.alpn, true)) |name| {
                accepted += 1;
                outcome.update(name orelse "none");
            } else |err| outcome.update(@errorName(err));
        } else if (ServerHello.parse(cut, test_offer)) |hello| {
            accepted += 1;
            outcome.update(@tagName(hello.version));
            outcome.update(hello.cookie);
            if (hello.retry) if (hello.retryShares(&shares, shares[0..1])) |chosen| {
                outcome.update(chosen[0].key);
            } else |err| outcome.update(@errorName(err));
        } else |err| outcome.update(@errorName(err));
    }
    try testing.expect(accepted > 1000);
    // Every build mode must reach the same decisions.
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "c8ec71ea5e1acb135930d8cff0dc982dffbadb99b7afddd8c9e845a394a91417");
    try testing.expectEqualSlices(u8, &expected, &outcome.finalResult());
}
