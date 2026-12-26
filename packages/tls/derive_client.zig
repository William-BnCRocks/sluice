//! Derive a TLS client from an audited Zig source. Every certificate the
//! client parses, from the peer or from the trust anchor that ends the path, is
//! decoded and checked by `certificate_policy.zig` first, for an explicit CA
//! bundle and for the Windows system-root refresh alike. RSA handshake
//! signatures must be as long as the modulus, and Ed25519 server keys reach
//! the Ed25519 verifier the audited source already contains. ECDH multiplies
//! by its secret scalar in constant time.
//!
//! The edits also add application protocol negotiation, HelloRetryRequest,
//! ECDHE-ECDSA suites for TLS 1.2, a minimum version and public key pins. The
//! message formats and rules for these are in `client_handshake.zig`; the
//! edits connect them to the audited handshake.
//!
//! After a TLS 1.3 handshake, a server's request for new sending keys is
//! answered by the writer, ahead of its next record. The stock source changes
//! the keys without telling the server. The client also announces new keys on
//! its own after 2^24 records. TLS 1.2 has no such message, so a connection
//! that sends more must be replaced by its owner.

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
        \\const negotiation = @import("client_handshake"); // sluice
        \\/// Loads the OS roots like `Certificate.Bundle.rescan`, without its Windows
        \\/// certificate context leak on error. Use it for `.ca = .bundle` system roots.
        \\pub const rescanSystemRoots = policy.rescanSystemRoots; // sluice
        \\pub const MinVersion = negotiation.MinVersion; // sluice
        \\pub const spki_pins_max = negotiation.spki_pins_max; // sluice
        ,
    },
    .{
        .find =
        \\application_cipher: tls.ApplicationCipher,
        \\
        \\
        ,
        .replace =
        \\application_cipher: tls.ApplicationCipher,
        \\/// sluice: the application protocol the server chose, or null when it chose
        \\/// none. Points into `Options.alpn_protocols`.
        \\alpn_protocol: ?[]const u8 = null,
        \\/// sluice: the server asked for new sending keys and has no answer yet. The
        \\/// reader sets this and the writer clears it. Otherwise each uses only its
        \\/// own keys and counter, so one thread may read while another writes,
        \\/// unless `ssl_key_log` is set.
        \\key_update_requested: std.atomic.Value(bool) = .init(false),
        \\
        \\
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
        .find =
        \\    pub const entropy_len = 240;
        ,
        .replace =
        \\    /// sluice: application protocols to offer in order of preference, such as
        \\    /// `&.{ "h2", "http/1.1" }`; see `Client.alpn_protocol` for the answer. A
        \\    /// server may ignore the offer. An answer that was not offered fails with
        \\    /// `TlsAlpnMismatch`. The names must outlive the client.
        \\    alpn_protocols: []const []const u8 = &.{},
        \\    /// sluice: refuse servers that choose an older version. TLS 1.2 stays
        \\    /// allowed by default because many servers still lack 1.3.
        \\    min_version: negotiation.MinVersion = .tls_1_2,
        \\    /// sluice: when set, the SHA-256 digest of the server certificate's DER
        \\    /// SubjectPublicKeyInfo must be one of these 1 to `spki_pins_max` values,
        \\    /// or the handshake fails with `SpkiPinMismatch`. This adds to the checks
        \\    /// of `host` and `ca` and replaces none of them. Only the leaf counts, so a
        \\    /// pin of an intermediate or root key never matches.
        \\    spki_pins: ?[]const [32]u8 = null,
        \\
        \\    pub const entropy_len = 240;
        ,
    },
    .{
        .find =
        \\pub const InitError = error{
        \\    InsufficientEntropy,
        ,
        .replace =
        \\pub const InitError = negotiation.Error || negotiation.OfferError || error{ // sluice
        \\    SpkiPinMismatch, // sluice
        \\    InsufficientEntropy,
        ,
    },
    .{
        .find = "        .no_verification => \"\",",
        .replace = "        .no_verification, .ip_address => \"\",",
    },
    .{
        .find =
        \\    const host_len: u16 = @intCast(host.len);
        \\
        \\
        ,
        .replace =
        \\    try negotiation.checkOffer(host, options.alpn_protocols, options.spki_pins); // sluice
        \\
        \\
        ,
    },
    .{
        .find =
        \\    const extensions_payload = tls.extension(.supported_versions, array(u8, tls.ProtocolVersion, .{
        \\        .tls_1_3,
        \\        .tls_1_2,
        \\    })) ++ tls.extension(.signature_algorithms, array(u16, tls.SignatureScheme, .{
        \\        .ecdsa_secp256r1_sha256,
        \\        .ecdsa_secp384r1_sha384,
        \\        .rsa_pkcs1_sha256,
        \\        .rsa_pkcs1_sha384,
        \\        .rsa_pkcs1_sha512,
        \\        .rsa_pss_rsae_sha256,
        \\        .rsa_pss_rsae_sha384,
        \\        .rsa_pss_rsae_sha512,
        \\        .rsa_pss_pss_sha256,
        \\        .rsa_pss_pss_sha384,
        \\        .rsa_pss_pss_sha512,
        \\        .rsa_pkcs1_sha1,
        \\        .ed25519,
        \\    })) ++ tls.extension(.supported_groups, array(u16, tls.NamedGroup, .{
        \\        .x25519_ml_kem768,
        \\        .secp256r1,
        \\        .secp384r1,
        \\        .x25519,
        \\    })) ++ tls.extension(.psk_key_exchange_modes, array(u8, tls.PskKeyExchangeMode, .{
        \\        .psk_dhe_ke,
        \\    })) ++ tls.extension(.key_share, array(
        \\        u16,
        \\        u8,
        \\        int(u16, @backingInt(tls.NamedGroup.x25519_ml_kem768)) ++
        \\            array(u16, u8, key_share.ml_kem768_kp.public_key.toBytes() ++ key_share.x25519_kp.public_key) ++
        \\            int(u16, @backingInt(tls.NamedGroup.secp256r1)) ++
        \\            array(u16, u8, key_share.secp256r1_kp.public_key.toUncompressedSec1()) ++
        \\            int(u16, @backingInt(tls.NamedGroup.secp384r1)) ++
        \\            array(u16, u8, key_share.secp384r1_kp.public_key.toUncompressedSec1()) ++
        \\            int(u16, @backingInt(tls.NamedGroup.x25519)) ++
        \\            array(u16, u8, key_share.x25519_kp.public_key),
        \\    ));
        \\    const server_name_extension = int(u16, @backingInt(tls.ExtensionType.server_name)) ++
        \\        int(u16, 2 + 1 + 2 + host_len) ++ // byte length of this extension payload
        \\        int(u16, 1 + 2 + host_len) ++ // server_name_list byte count
        \\        .{0x00} ++ // name_type
        \\        int(u16, host_len);
        \\    const server_name_extension_len = switch (options.host) {
        \\        .no_verification => 0,
        \\        .explicit => server_name_extension.len + host_len,
        \\    };
        \\
        \\    const extensions_header =
        \\        int(u16, @intCast(extensions_payload.len + server_name_extension_len)) ++
        \\        extensions_payload ++
        \\        server_name_extension;
        \\
        \\    const client_hello =
        \\        int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
        \\        client_hello_rand ++
        \\        [1]u8{32} ++ legacy_session_id ++
        \\        cipher_suites ++
        \\        array(u8, tls.CompressionMethod, .{.null}) ++
        \\        extensions_header;
        \\
        \\    const out_handshake = .{@backingInt(tls.HandshakeType.client_hello)} ++
        \\        int(u24, @intCast(client_hello.len - server_name_extension.len + server_name_extension_len)) ++
        \\        client_hello;
        \\
        \\    const cleartext_header_buf = .{@backingInt(tls.ContentType.handshake)} ++
        \\        int(u16, @backingInt(tls.ProtocolVersion.tls_1_0)) ++
        \\        int(u16, @intCast(out_handshake.len - server_name_extension.len + server_name_extension_len)) ++
        \\        out_handshake;
        \\    const cleartext_header = switch (options.host) {
        \\        .no_verification => cleartext_header_buf[0 .. cleartext_header_buf.len - server_name_extension.len],
        \\        .explicit => &cleartext_header_buf,
        \\    };
        \\
        \\    {
        \\        var iovecs: [2][]const u8 = .{ cleartext_header, host };
        \\        try output.writeVecAll(iovecs[0..if (host.len == 0) 1 else 2]);
        \\        try output.flush();
        \\    }
        ,
        .replace =
        \\    defer crypto.secureZero(u8, mem.asBytes(&key_share)); // sluice
        \\
        \\    // sluice: the first hello carries a key for every offered group except
        \\    // P-384. A server that accepts only P-384 asks for it with a
        \\    // HelloRetryRequest.
        \\    const x25519_ml_kem768_share = key_share.ml_kem768_kp.public_key.toBytes() ++ key_share.x25519_kp.public_key;
        \\    const secp256r1_share = key_share.secp256r1_kp.public_key.toUncompressedSec1();
        \\    const secp384r1_share = key_share.secp384r1_kp.public_key.toUncompressedSec1();
        \\    const all_shares = [_]negotiation.KeyShareEntry{
        \\        .{ .group = .x25519_ml_kem768, .key = &x25519_ml_kem768_share },
        \\        .{ .group = .secp256r1, .key = &secp256r1_share },
        \\        .{ .group = .x25519, .key = &key_share.x25519_kp.public_key },
        \\        .{ .group = .secp384r1, .key = &secp384r1_share },
        \\    };
        \\    var hello: negotiation.ClientHello = .{
        \\        .random = &client_hello_rand,
        \\        .session_id = &legacy_session_id,
        \\        .host = host,
        \\        .alpn = options.alpn_protocols,
        \\        .min_version = options.min_version,
        \\        .key_shares = all_shares[0..3],
        \\    };
        \\    var hello_buf: [negotiation.client_hello_max]u8 = undefined;
        \\    var hello_message = hello.encode(&hello_buf);
        \\    try sendHello(output, .tls_1_0, hello_message);
        \\    // The cipher suite of a HelloRetryRequest; at most one is accepted.
        \\    var retry_suite: ?tls.CipherSuite = null;
        \\    var cipher_suite: tls.CipherSuite = undefined;
        \\    var alpn_protocol: ?[]const u8 = null;
        ,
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
        \\                if (record_ct != .application_data) return error.TlsUnexpectedMessage;
        ,
        .replace =
        \\                // sluice: servers send this record for middleboxes, after either
        \\                // hello or not at all. It carries nothing (RFC 8446 5).
        \\                if (record_ct == .change_cipher_spec) {
        \\                    if (!mem.eql(u8, record_buffer, &.{1})) return error.TlsUnexpectedMessage;
        \\                    continue :fragment;
        \\                }
        \\                if (record_ct != .application_data) return error.TlsUnexpectedMessage;
        ,
    },
    .{
        .find =
        \\                        try hsd.ensure(2 + 32 + 1);
        \\                        const legacy_version = hsd.decode(u16);
        \\                        @memcpy(&server_hello_rand, hsd.array(32));
        \\                        if (mem.eql(u8, &server_hello_rand, &tls.hello_retry_request_sequence)) {
        \\                            // This is a HelloRetryRequest message. This client implementation
        \\                            // does not expect to get one.
        \\                            return error.TlsUnexpectedMessage;
        \\                        }
        \\                        const legacy_session_id_echo_len = hsd.decode(u8);
        \\                        try hsd.ensure(legacy_session_id_echo_len + 2 + 1);
        \\                        const legacy_session_id_echo = hsd.slice(legacy_session_id_echo_len);
        \\                        const cipher_suite_tag = hsd.decode(tls.CipherSuite);
        \\                        hsd.skip(1); // legacy_compression_method
        \\                        var supported_version: ?u16 = null;
        \\                        if (!hsd.eof()) {
        \\                            try hsd.ensure(2);
        \\                            const extensions_size = hsd.decode(u16);
        \\                            var all_extd = try hsd.sub(extensions_size);
        \\                            while (!all_extd.eof()) {
        \\                                try all_extd.ensure(2 + 2);
        \\                                const et = all_extd.decode(tls.ExtensionType);
        \\                                const ext_size = all_extd.decode(u16);
        \\                                var extd = try all_extd.sub(ext_size);
        \\                                switch (et) {
        \\                                    .supported_versions => {
        \\                                        if (supported_version) |_| return error.TlsIllegalParameter;
        \\                                        try extd.ensure(2);
        \\                                        supported_version = extd.decode(u16);
        \\                                    },
        \\                                    .key_share => {
        \\                                        if (key_share.getSharedSecret()) |_| return error.TlsIllegalParameter;
        \\                                        try extd.ensure(4);
        \\                                        const named_group = extd.decode(tls.NamedGroup);
        \\                                        const key_size = extd.decode(u16);
        \\                                        try extd.ensure(key_size);
        \\                                        try key_share.exchange(named_group, extd.slice(key_size));
        \\                                    },
        \\                                    else => {},
        \\                                }
        \\                            }
        \\                        }
        \\
        \\                        tls_version = @fromBackingInt(@intCast(supported_version orelse legacy_version));
        \\                        switch (tls_version) {
        \\                            .tls_1_3 => if (!mem.eql(u8, legacy_session_id_echo, &legacy_session_id)) return error.TlsIllegalParameter,
        \\                            .tls_1_2 => if (mem.eql(u8, server_hello_rand[24..31], "DOWNGRD") and
        \\                                server_hello_rand[31] >> 1 == 0x00) return error.TlsIllegalParameter,
        \\                            else => return error.TlsIllegalParameter,
        \\                        }
        \\
        \\                        switch (cipher_suite_tag) {
        \\                            inline .AES_128_GCM_SHA256,
        \\                            .AES_256_GCM_SHA384,
        \\                            .CHACHA20_POLY1305_SHA256,
        \\                            .AEGIS_256_SHA512,
        \\                            .AEGIS_128L_SHA256,
        \\
        \\                            .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        \\                            .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        \\                            .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        \\                            => |tag| {
        \\                                handshake_cipher = @unionInit(tls.HandshakeCipher, @tagName(tag.with()), .{
        \\                                    .transcript_hash = .init(.{}),
        \\                                    .version = undefined,
        \\                                });
        \\                                const p = &@field(handshake_cipher, @tagName(tag.with()));
        \\                                p.transcript_hash.update(cleartext_header[tls.record_header_len..]); // Client Hello part 1
        \\                                p.transcript_hash.update(host); // Client Hello part 2
        \\                                p.transcript_hash.update(wrapped_handshake);
        \\                            },
        ,
        .replace =
        \\                        // sluice: `negotiation.ServerHello` parses and checks the message.
        \\                        const server_hello: negotiation.ServerHello = try .parse(hsd.rest(), .{
        \\                            .session_id = &legacy_session_id,
        \\                            .alpn = options.alpn_protocols,
        \\                            .min_version = options.min_version,
        \\                        });
        \\                        server_hello_rand = server_hello.random;
        \\                        tls_version = server_hello.version;
        \\                        cipher_suite = server_hello.cipher_suite;
        \\                        alpn_protocol = server_hello.alpn;
        \\                        // Both messages end a flight or change keys, so nothing may
        \\                        // follow in their record (RFC 8446 5.1).
        \\                        if (tls_version == .tls_1_3 and !ctd.eof()) return error.TlsUnexpectedMessage;
        \\                        if (retry_suite) |suite| {
        \\                            if (server_hello.retry) return error.TlsUnexpectedMessage;
        \\                            if (tls_version != .tls_1_3 or cipher_suite != suite) return error.TlsIllegalParameter;
        \\                        }
        \\
        \\                        switch (cipher_suite) {
        \\                            inline .AES_128_GCM_SHA256,
        \\                            .AES_256_GCM_SHA384,
        \\                            .CHACHA20_POLY1305_SHA256,
        \\                            .AEGIS_256_SHA512,
        \\                            .AEGIS_128L_SHA256,
        \\
        \\                            .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        \\                            .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        \\                            .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        \\                            .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        \\                            .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        \\                            .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        \\                            => |tag| {
        \\                                if (retry_suite == null) handshake_cipher = @unionInit(tls.HandshakeCipher, @tagName(tag.with()), .{
        \\                                    .transcript_hash = .init(.{}),
        \\                                    .version = undefined,
        \\                                });
        \\                                const p = &@field(handshake_cipher, @tagName(tag.with()));
        \\                                if (server_hello.retry) {
        \\                                    // The transcript starts with a hash of the first
        \\                                    // hello in its place (RFC 8446 4.4.1).
        \\                                    const Hash = @TypeOf(p.*).A.Hash;
        \\                                    var first_hello: [Hash.digest_length]u8 = undefined;
        \\                                    Hash.hash(hello_message, &first_hello, .{});
        \\                                    p.transcript_hash.update(&(.{@backingInt(tls.HandshakeType.message_hash)} ++ array(u24, u8, first_hello)));
        \\                                    p.transcript_hash.update(wrapped_handshake);
        \\                                    hello.key_shares = try server_hello.retryShares(&all_shares, hello.key_shares);
        \\                                    hello.cookie = server_hello.cookie;
        \\                                    hello_message = hello.encode(&hello_buf);
        \\                                    p.transcript_hash.update(hello_message);
        \\                                } else {
        \\                                    if (retry_suite == null) p.transcript_hash.update(hello_message);
        \\                                    p.transcript_hash.update(wrapped_handshake);
        \\                                }
        \\                            },
        ,
    },
    .{
        .find =
        \\                        switch (tls_version) {
        \\                            .tls_1_3 => {
        \\                                switch (cipher_suite_tag) {
        ,
        .replace =
        \\                        if (server_hello.retry) {
        \\                            retry_suite = cipher_suite;
        \\                            try sendHello(output, .tls_1_2, hello_message);
        \\                            break;
        \\                        }
        \\                        if (server_hello.key_share) |share| {
        \\                            // Only a key this client sent can be answered.
        \\                            if (negotiation.findShare(hello.key_shares, share.group) == null) return error.TlsIllegalParameter;
        \\                            try key_share.exchange(share.group, share.key);
        \\                        }
        \\                        switch (tls_version) {
        \\                            .tls_1_3 => {
        \\                                switch (cipher_suite) { // sluice
        ,
    },
    .{
        .find =
        \\                                pending_cipher_state = .handshake;
        \\                                handshake_state = .encrypted_extensions;
        \\                            },
        \\                            .tls_1_2 => switch (cipher_suite_tag) {
        \\                                .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        \\                                .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        \\                                .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        \\                                => handshake_state = .certificate,
        \\                                else => return error.TlsIllegalParameter,
        ,
        .replace =
        \\                                // sluice: the server need not send change_cipher_spec, and
        \\                                // after a HelloRetryRequest it already has.
        \\                                pending_cipher_state = .handshake;
        \\                                cipher_state = .handshake;
        \\                                handshake_state = .encrypted_extensions;
        \\                            },
        \\                            .tls_1_2 => switch (cipher_suite) { // sluice
        \\                                .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        \\                                .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        \\                                .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        \\                                .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        \\                                .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        \\                                .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        \\                                => handshake_state = .certificate,
        \\                                else => return error.TlsIllegalParameter,
        ,
    },
    .{
        .find =
        \\                        try hsd.ensure(2);
        \\                        const total_ext_size = hsd.decode(u16);
        \\                        var all_extd = try hsd.sub(total_ext_size);
        \\                        while (!all_extd.eof()) {
        \\                            try all_extd.ensure(4);
        \\                            const et = all_extd.decode(tls.ExtensionType);
        \\                            const ext_size = all_extd.decode(u16);
        \\                            const extd = try all_extd.sub(ext_size);
        \\                            _ = extd;
        \\                            switch (et) {
        \\                                .server_name => {},
        \\                                else => {},
        \\                            }
        \\                        }
        ,
        .replace =
        \\                        alpn_protocol = try negotiation.encryptedExtensions(hsd.rest(), options.alpn_protocols, host.len != 0); // sluice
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
        \\                            .trust_chain_established => try cert_path.requirePin(options.spki_pins), // sluice
        \\                            .certificate => return error.TlsCertificateNotVerified, // sluice
        ,
    },
    .{
        .find =
        \\                        try main_cert_pub_key.verifySignature(&hsd, &.{ &client_hello_rand, &server_hello_rand, hsd.buf[0..hsd.idx] });
        ,
        .replace =
        \\                        try main_cert_pub_key.verifySignature(tls_version, cipher_suite, &hsd, &.{ &client_hello_rand, &server_hello_rand, hsd.buf[0..hsd.idx] }); // sluice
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
        \\                            .trust_chain_established => try cert_path.requirePin(options.spki_pins), // sluice
        \\                            .certificate => return error.TlsCertificateNotVerified, // sluice
        ,
    },
    .{
        .find =
        \\                                try main_cert_pub_key.verifySignature(&hsd, &.{
        ,
        .replace =
        \\                                try main_cert_pub_key.verifySignature(tls_version, cipher_suite, &hsd, &.{ // sluice
        ,
    },
    .{
        .find =
        \\                            .ssl_key_log = options.ssl_key_log,
        \\                        };
        ,
        .replace =
        \\                            .ssl_key_log = options.ssl_key_log,
        \\                            .alpn_protocol = alpn_protocol, // sluice
        \\                        };
        ,
    },
    .{
        .find =
        \\}
        \\
        \\fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        ,
        .replace =
        \\}
        \\
        \\// sluice
        \\fn sendHello(output: *Writer, record_version: tls.ProtocolVersion, message: []const u8) Writer.Error!void {
        \\    try output.writeAll(&(.{@backingInt(tls.ContentType.handshake)} ++
        \\        int(u16, @backingInt(record_version)) ++
        \\        int(u16, @intCast(message.len))));
        \\    try output.writeAll(message);
        \\    try output.flush();
        \\}
        \\
        \\fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        ,
    },
    .{
        .find =
        \\    const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
        \\    var ciphertext_end: usize = 0;
        \\    var total_clear: usize = 0;
        ,
        .replace =
        \\    const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
        \\    var ciphertext_end: usize = prepareKeyUpdate(c, ciphertext_buf); // sluice
        \\    var total_clear: usize = 0;
        ,
    },
    .{
        .find =
        \\    const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
        \\    const prepared = prepareCiphertextRecord(c, ciphertext_buf, w.buffered(), .application_data);
        \\    output.advance(prepared.ciphertext_end);
        \\    w.end = 0;
        \\}
        ,
        .replace =
        \\    // sluice: repeats when a write buffer near `min_buffer_len` does not fit
        \\    // behind the key update, where stock dropped what was left over.
        \\    while (true) {
        \\        const ciphertext_buf = try output.writableSliceGreedy(min_buffer_len);
        \\        const update_len = prepareKeyUpdate(c, ciphertext_buf);
        \\        const prepared = prepareCiphertextRecord(c, ciphertext_buf[update_len..], w.buffered(), .application_data);
        \\        output.advance(update_len + prepared.ciphertext_end);
        \\        _ = w.consume(prepared.cleartext_len);
        \\        if (w.end == 0) return;
        \\    }
        \\}
        ,
    },
    .{
        .find =
        \\fn prepareCiphertextRecord(
        \\    c: *Client,
        ,
        .replace =
        \\/// sluice: records sent under one key. RFC 8446 5.5 allows about 2^24.5 full
        \\/// records for AES-GCM, and one call seals at most a buffer of them more.
        \\const records_per_key = 1 << 24;
        \\
        \\/// sluice: seals the KeyUpdate that is due, if any, under the current key and
        \\/// then changes to the next one. Runs in the writer only, once `ciphertext_buf`
        \\/// is secured, so nothing fails between the message and the change. Any number
        \\/// of requests since the last call get one answer (RFC 8446 4.6.3).
        \\fn prepareKeyUpdate(c: *Client, ciphertext_buf: []u8) usize {
        \\    if (c.tls_version != .tls_1_3) return 0;
        \\    const requested = c.key_update_requested.swap(false, .acquire);
        \\    if (!requested and c.write_seq < records_per_key) return 0;
        \\    const message = .{@backingInt(tls.HandshakeType.key_update)} ++
        \\        int(u24, 1) ++ .{@backingInt(tls.KeyUpdateRequest.update_not_requested)};
        \\    const prepared = prepareCiphertextRecord(c, ciphertext_buf, &message, .handshake);
        \\    assert(prepared.cleartext_len == message.len);
        \\    switch (c.application_cipher) {
        \\        inline else => |*p| {
        \\            const pv = &p.tls_1_3;
        \\            const P = @TypeOf(p.*);
        \\            const client_secret = hkdfExpandLabel(P.Hkdf, pv.client_secret, "traffic upd", "", P.Hash.digest_length);
        \\            if (c.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
        \\                .counter = key_log.clientCounter(),
        \\                .client_random = &key_log.client_random,
        \\            }, .{
        \\                .CLIENT_TRAFFIC_SECRET = &client_secret,
        \\            });
        \\            pv.client_secret = client_secret;
        \\            pv.client_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length);
        \\            pv.client_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length);
        \\        },
        \\    }
        \\    c.write_seq = 0;
        \\    return prepared.ciphertext_end;
        \\}
        \\
        \\fn prepareCiphertextRecord(
        \\    c: *Client,
        ,
    },
    // By value, each read would copy what another thread's writer is changing.
    .{
        .find = "pub fn eof(c: Client) bool {",
        .replace = "pub fn eof(c: *const Client) bool { // sluice",
    },
    .{
        .find =
        \\                const handshake_type: tls.HandshakeType = @fromBackingInt(@intCast(cleartext[ct_i]));
        ,
        .replace =
        \\                // sluice: the server chose this length.
        \\                if (cleartext.len - ct_i < 4) return failRead(c, error.TlsDecodeError);
        \\                const handshake_type: tls.HandshakeType = @fromBackingInt(@intCast(cleartext[ct_i]));
        ,
    },
    .{
        .find =
        \\                        if (handshake.len != 1) return failRead(c, error.TlsDecodeError);
        ,
        .replace =
        \\                        if (c.tls_version != .tls_1_3) return failRead(c, error.TlsUnexpectedMessage); // sluice
        \\                        if (handshake.len != 1) return failRead(c, error.TlsDecodeError);
        \\                        // sluice: checked before the keys change. What follows a key
        \\                        // update uses the new keys, so it ends its record (RFC 8446 5.1).
        \\                        const request: tls.KeyUpdateRequest = @fromBackingInt(handshake[0]);
        \\                        switch (request) {
        \\                            .update_requested, .update_not_requested => {},
        \\                            _ => return failRead(c, error.TlsIllegalParameter),
        \\                        }
        \\                        if (next_handshake_i != cleartext.len) return failRead(c, error.TlsUnexpectedMessage);
        ,
    },
    .{
        .find =
        \\                        switch (@as(tls.KeyUpdateRequest, @fromBackingInt(@intCast(handshake[0])))) {
        \\                            .update_requested => {
        \\                                switch (c.application_cipher) {
        \\                                    inline else => |*p| {
        \\                                        const pv = &p.tls_1_3;
        \\                                        const P = @TypeOf(p.*);
        \\                                        const client_secret = hkdfExpandLabel(P.Hkdf, pv.client_secret, "traffic upd", "", P.Hash.digest_length);
        \\                                        if (c.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
        \\                                            .counter = key_log.clientCounter(),
        \\                                            .client_random = &key_log.client_random,
        \\                                        }, .{
        \\                                            .CLIENT_TRAFFIC_SECRET = &client_secret,
        \\                                        });
        \\                                        pv.client_secret = client_secret;
        \\                                        pv.client_key = hkdfExpandLabel(P.Hkdf, client_secret, "key", "", P.AEAD.key_length);
        \\                                        pv.client_iv = hkdfExpandLabel(P.Hkdf, client_secret, "iv", "", P.AEAD.nonce_length);
        \\                                    },
        \\                                }
        \\                                c.write_seq = 0;
        \\                            },
        \\                            .update_not_requested => {},
        \\                            _ => return failRead(c, error.TlsIllegalParameter),
        \\                        }
        ,
        .replace =
        \\                        // sluice: a reader must not write. The answer waits for the writer.
        \\                        if (request == .update_requested) c.key_update_requested.store(true, .release);
        ,
    },
    // The ephemeral ECDH scalar is secret. The stock source passes it to
    // `mulPublic`, which std documents as variable-time and for public scalars.
    .{
        .find = "                const mul = pk.p.mulPublic(ks.secp256r1_kp.secret_key.bytes, .big) catch",
        .replace = "                const mul = pk.p.mul(ks.secp256r1_kp.secret_key.bytes, .big) catch // sluice",
    },
    .{
        .find = "                const mul = pk.p.mulPublic(ks.secp384r1_kp.secret_key.bytes, .big) catch",
        .replace = "                const mul = pk.p.mul(ks.secp384r1_kp.secret_key.bytes, .big) catch // sluice",
    },
    .{
        .find =
        \\    algo: Certificate.AlgorithmCategory,
        \\    buf: [600]u8,
        ,
        .replace =
        \\    algo: Certificate.Parsed.PubKeyAlgo, // sluice: with the curve
        \\    buf: [600]u8,
        ,
    },
    .{
        .find =
        \\        algo: Certificate.AlgorithmCategory,
        \\        pub_key: []const u8,
        ,
        .replace =
        \\        algo: Certificate.Parsed.PubKeyAlgo, // sluice
        \\        pub_key: []const u8,
        ,
    },
    .{
        .find =
        \\        cert_pub_key: *const CertificatePublicKey,
        ,
        .replace =
        \\        cert_pub_key: *const CertificatePublicKey,
        \\        version: tls.ProtocolVersion, // sluice
        \\        cipher_suite: tls.CipherSuite, // sluice
        ,
    },
    .{
        .find =
        \\        const encoded_sig = sigd.slice(sig_len);
        \\
        \\        if (cert_pub_key.algo != @as(Certificate.AlgorithmCategory, switch (scheme) {
        \\            .ecdsa_secp256r1_sha256,
        \\            .ecdsa_secp384r1_sha384,
        \\            => .X9_62_id_ecPublicKey,
        \\            .rsa_pkcs1_sha256,
        \\            .rsa_pkcs1_sha384,
        \\            .rsa_pkcs1_sha512,
        \\            .rsa_pss_rsae_sha256,
        \\            .rsa_pss_rsae_sha384,
        \\            .rsa_pss_rsae_sha512,
        \\            .rsa_pkcs1_sha1,
        \\            => .rsaEncryption,
        \\            .rsa_pss_pss_sha256,
        \\            .rsa_pss_pss_sha384,
        \\            .rsa_pss_pss_sha512,
        \\            => .rsassa_pss,
        \\            else => return error.TlsBadSignatureScheme,
        \\        })) return error.TlsBadSignatureScheme;
        ,
        .replace =
        \\        const encoded_sig = sigd.slice(sig_len);
        \\        // sluice: the signature ends both messages that carry one, and the
        \\        // scheme must be offered and fit the version, the suite and the key.
        \\        if (!sigd.eof()) return error.TlsDecodeError;
        \\        if (!negotiation.signatureAllowed(version, cipher_suite, cert_pub_key.algo, scheme)) return error.TlsBadSignatureScheme;
        ,
    },
    .{
        .find =
        \\            => |comptime_scheme| {
        \\                const Ecdsa = SchemeEcdsa(comptime_scheme);
        \\                const sig = try Ecdsa.Signature.fromDer(encoded_sig);
        \\                const key = try Ecdsa.PublicKey.fromSec1(pub_key);
        \\                var ver = try sig.verifier(key);
        \\                for (msg) |part| ver.update(part);
        \\                try ver.verify();
        \\            },
        ,
        .replace =
        \\            // sluice: TLS 1.2 schemes name the hash, the key names the curve.
        \\            => |comptime_scheme| switch (cert_pub_key.algo.X9_62_id_ecPublicKey) {
        \\                inline .X9_62_prime256v1, .secp384r1 => |curve| {
        \\                    const Ecdsa = crypto.sign.ecdsa.Ecdsa(curve.Curve(), SchemeHash(comptime_scheme));
        \\                    const sig = try Ecdsa.Signature.fromDer(encoded_sig);
        \\                    const key = try Ecdsa.PublicKey.fromSec1(pub_key);
        \\                    var ver = try sig.verifier(key);
        \\                    for (msg) |part| ver.update(part);
        \\                    try ver.verify();
        \\                },
        \\                .secp521r1 => return error.TlsBadSignatureScheme,
        \\            },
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
    .{
        .find =
        \\/// The priority order here is chosen based on what crypto algorithms Zig has
        \\/// available in the standard library as well as what is faster. Following are
        \\/// a few data points on the relative performance of these algorithms.
        \\///
        \\/// Measurement taken with 0.11.0-dev.810+c2f5848fe
        \\/// on x86_64-linux Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz:
        \\/// zig run .lib/std/crypto/benchmark.zig -OReleaseFast
        \\///       aegis-128l:      15382 MiB/s
        \\///        aegis-256:       9553 MiB/s
        \\///       aes128-gcm:       3721 MiB/s
        \\///       aes256-gcm:       3010 MiB/s
        \\/// chacha20Poly1305:        597 MiB/s
        \\///
        \\/// Measurement taken with 0.11.0-dev.810+c2f5848fe
        \\/// on x86_64-linux Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz:
        \\/// zig run .lib/std/crypto/benchmark.zig -OReleaseFast -mcpu=baseline
        \\///       aegis-128l:        629 MiB/s
        \\/// chacha20Poly1305:        529 MiB/s
        \\///        aegis-256:        461 MiB/s
        \\///       aes128-gcm:        138 MiB/s
        \\///       aes256-gcm:        120 MiB/s
        \\const cipher_suites = if (crypto.core.aes.has_hardware_support)
        \\    array(u16, tls.CipherSuite, .{
        \\        .AEGIS_128L_SHA256,
        \\        .AEGIS_256_SHA512,
        \\        .AES_128_GCM_SHA256,
        \\        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        \\        .AES_256_GCM_SHA384,
        \\        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        \\        .CHACHA20_POLY1305_SHA256,
        \\        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        \\    })
        \\else
        \\    array(u16, tls.CipherSuite, .{
        \\        .CHACHA20_POLY1305_SHA256,
        \\        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        \\        .AEGIS_128L_SHA256,
        \\        .AEGIS_256_SHA512,
        \\        .AES_128_GCM_SHA256,
        \\        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        \\        .AES_256_GCM_SHA384,
        \\        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        \\    });
        ,
        .replace =
        \\// sluice: `client_handshake.zig` holds the cipher suites.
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

/// Appended to the derived source, where these tests reach the private
/// `KeyShare`. The first two vectors are COUNT = 0 of P-256 and P-384 in NIST
/// CAVP `KAS_ECC_CDH_PrimitiveTest`, the last is from RFC 7748 section 6.1.
const derived_tests =
    \\
    \\test "ECDH known answers" { // sluice
    \\    const hex = struct {
    \\        fn hex(comptime text: []const u8) [text.len / 2]u8 {
    \\            var out: [text.len / 2]u8 = undefined;
    \\            _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    \\            return out;
    \\        }
    \\    }.hex;
    \\    var ks: KeyShare = try .init(&@as([176]u8, @splat(7)));
    \\    ks.secp256r1_kp.secret_key.bytes = hex("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
    \\    const p256 = hex("04" ++
    \\        "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287" ++
    \\        "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac");
    \\    try ks.exchange(.secp256r1, &p256);
    \\    try std.testing.expectEqualSlices(u8, &hex("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b"), ks.getSharedSecret().?);
    \\    ks.secp384r1_kp.secret_key.bytes = hex("3cc3122a68f0d95027ad38c067916ba0eb8c38894d22e1b1" ++
    \\        "5618b6818a661774ad463b205da88cf699ab4d43c9cf98a1");
    \\    const p384 = hex("04" ++
    \\        "a7c76b970c3b5fe8b05d2838ae04ab47697b9eaf52e764592efda27fe7513272734466b400091adbf2d68c58e0c50066" ++
    \\        "ac68f19f2e1cb879aed43a9969b91a0839c4c38a49749b661efedf243451915ed0905a32b060992b468c64766fc8437a");
    \\    try ks.exchange(.secp384r1, &p384);
    \\    try std.testing.expectEqualSlices(u8, &hex("5f9d29dc5e31a163060356213669c8ce132e22f57c9a04f4" ++
    \\        "0ba7fcead493b457e5621e766c40a2e3d4d6a04b25e533f1"), ks.getSharedSecret().?);
    \\    ks.x25519_kp.secret_key = hex("5dab087e624a8a4b79e17f8b83800ee6" ++ "6f3bb1292618b6fd1c2f8b27ff88e0eb");
    \\    try ks.exchange(.x25519, &hex("8520f0098930a754748b7ddcb43ef75a" ++ "0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    \\    try std.testing.expectEqualSlices(u8, &hex("4a5d9d5ba4ce2de1728e3bf480350f25" ++ "e07e21c947d19e3376f09b3c1e161742"), ks.getSharedSecret().?);
    \\    // Points off the curve and zero scalars never produce a secret.
    \\    var off = p256;
    \\    off[64] ^= 1;
    \\    try std.testing.expectError(error.TlsDecryptFailure, ks.exchange(.secp256r1, &off));
    \\    ks.secp256r1_kp.secret_key.bytes = @splat(0);
    \\    try std.testing.expectError(error.TlsDecryptFailure, ks.exchange(.secp256r1, &p256));
    \\}
    \\
    \\test "post-handshake messages the server cut short or may not send are errors" { // sluice
    \\    const Chacha = crypto.aead.chacha_poly.ChaCha20Poly1305;
    \\    const Seal = struct {
    \\        fn seal(comptime plain: []const u8, comptime version: tls.ProtocolVersion) [5 + plain.len + 16]u8 {
    \\            const len: u16 = plain.len + 16;
    \\            var out: [5 + plain.len + 16]u8 = undefined;
    \\            const inner = version == .tls_1_3;
    \\            out[0..5].* = [_]u8{ if (inner) 0x17 else 0x16, 3, 3 } ++ int(u16, len);
    \\            const header = out[0..5].*;
    \\            const ad12 = @as([8]u8, @splat(0)) ++ header[0..3].* ++ int(u16, plain.len);
    \\            const ad: []const u8 = if (inner) &header else &ad12;
    \\            Chacha.encrypt(out[5..][0..plain.len], out[5 + plain.len ..][0..16], plain, ad, @splat(0), @splat(0));
    \\            return out;
    \\        }
    \\    };
    \\    const P = tls.ApplicationCipherT(Chacha, crypto.hash.sha2.Sha256, 0);
    \\    const keys13: tls.ApplicationCipher = .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_3 = mem.zeroes(P.Tls_1_3) } };
    \\    const keys12: tls.ApplicationCipher = .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_2 = mem.zeroes(P.Tls_1_2) } };
    \\    // One to three bytes of a message header, alone and after a whole message.
    \\    inline for (.{ "\x18", "\x18\x00", "\x18\x00\x00", "\x04\x00\x00\x00\x18" }) |cut| {
    \\        try std.testing.expectEqual(error.TlsDecodeError, testReadError(&Seal.seal(cut ++ "\x16", .tls_1_3), .tls_1_3, keys13));
    \\        try std.testing.expectEqual(error.TlsDecodeError, testReadError(&Seal.seal(cut, .tls_1_2), .tls_1_2, keys12));
    \\    }
    \\    // KeyUpdate exists only in TLS 1.3.
    \\    try std.testing.expectEqual(error.TlsUnexpectedMessage, testReadError(&Seal.seal("\x18\x00\x00\x01\x00", .tls_1_2), .tls_1_2, keys12));
    \\}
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
    try out.appendSlice(gpa, derived_tests);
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
    // Both signature checks ask the shared rule table first, which also lets
    // Ed25519 server keys reach the one Ed25519 verifier the audited source has.
    try std.testing.expectEqual(@as(usize, 1), count(source, "inline .ed25519 => |comptime_scheme| {"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "if (!negotiation.signatureAllowed(version, cipher_suite, cert_pub_key.algo, scheme))"));
    try std.testing.expectEqual(@as(usize, 2), count(derived, "verifySignature(tls_version, cipher_suite, &hsd,"));
    // Both ways to leave the trusted state check the pins.
    try std.testing.expectEqual(@as(usize, 2), count(derived, ".trust_chain_established => try cert_path.requirePin(options.spki_pins),"));
    try std.testing.expectEqual(@as(usize, 0), count(derived, ".trust_chain_established => {},"));
    // RSA handshake signatures are length-checked before the fixed-size copy.
    try std.testing.expectEqual(@as(usize, 1), count(derived, "RsaSignature.fromBytes("));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "if (!policy.rsaHandshakeSignature(modulus_len, encoded_sig.len))"));
    // Only the writer changes the sending keys, after announcing it.
    try std.testing.expectEqual(@as(usize, 1), count(derived, "pv.client_secret = client_secret;"));
    try std.testing.expectEqual(@as(usize, 2), count(derived, "= prepareKeyUpdate(c, ciphertext_buf);"));
    // Nothing copies the client while another thread uses it.
    try std.testing.expectEqual(@as(usize, 0), count(derived, "(c: Client"));
    // No secret scalar reaches the variable-time multiplication.
    try std.testing.expectEqual(@as(usize, 2), count(source, "mulPublic"));
    try std.testing.expectEqual(@as(usize, 0), count(derived, "mulPublic"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "pk.p.mul(ks.secp256r1_kp.secret_key.bytes, .big)"));
    try std.testing.expectEqual(@as(usize, 1), count(derived, "pk.p.mul(ks.secp384r1_kp.secret_key.bytes, .big)"));
}
