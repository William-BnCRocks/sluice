//! The derived TLS client against scripted servers, in memory and without
//! randomness.
//!
//! The client's entropy is fixed, so a script runs the client once to learn its
//! ClientHello, builds the server's bytes for it and runs the client again. The
//! key schedule here is separate from the client's: a client that keeps a
//! different transcript cannot decrypt the next record.
//!
//! The server certificate is a committed fixture with this test's public key in
//! place of its own. Its signature is therefore wrong, so these tests leave
//! certificate verification off. `tests/tls_client.py` covers verified paths
//! against OpenSSL.

const std = @import("std");
const Client = @import("verified_tls_client");
const tls = std.crypto.tls;
const Sha256 = std.crypto.hash.sha2.Sha256;
const X25519 = std.crypto.dh.X25519;
const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const testing = std.testing;

const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

/// Bytes a script assembles; every length prefix counts what follows it.
const Bytes = struct {
    arena: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,

    fn raw(self: *Bytes, data: []const u8) *Bytes {
        self.list.appendSlice(self.arena, data) catch @panic("OOM");
        return self;
    }

    fn int(self: *Bytes, comptime T: type, value: T) *Bytes {
        return self.raw(&tls.int(T, value));
    }

    fn vector(self: *Bytes, comptime Len: type, data: []const u8) *Bytes {
        return self.int(Len, @intCast(data.len)).raw(data);
    }
};

const Ext = struct { tls.ExtensionType, []const u8 };

/// Runs the client on `input` and keeps what it wrote.
const Run = struct {
    result: Client.InitError!Client,
    sent: []const u8,

    fn records(self: Run, content_type: tls.ContentType) usize {
        var n: usize = 0;
        var rest = self.sent;
        while (rest.len != 0) {
            if (rest[0] == @backingInt(content_type)) n += 1;
            rest = rest[5 + std.mem.readInt(u16, rest[3..5], .big) ..];
        }
        return n;
    }

    /// Body of the `index`th handshake record.
    fn handshake(self: Run, index: usize) []const u8 {
        var n: usize = 0;
        var rest = self.sent;
        while (true) {
            const len = std.mem.readInt(u16, rest[3..5], .big);
            if (rest[0] == @backingInt(tls.ContentType.handshake)) {
                if (n == index) return rest[5..][0..len];
                n += 1;
            }
            rest = rest[5 + len ..];
        }
    }
};

const Script = struct {
    state: std.heap.ArenaAllocator,
    alpn: []const []const u8 = &.{},
    pins: ?[]const [32]u8 = null,
    min_version: Client.MinVersion = .tls_1_2,

    const entropy: [Client.Options.entropy_len]u8 = blk: {
        var all: [Client.Options.entropy_len]u8 = undefined;
        for (&all, 1..) |*b, i| b.* = @intCast(i);
        break :blk all;
    };

    fn init() Script {
        return .{ .state = .init(testing.allocator) };
    }

    fn deinit(self: *Script) void {
        self.state.deinit();
    }

    fn bytes(self: *Script) *Bytes {
        const b = self.state.allocator().create(Bytes) catch @panic("OOM");
        b.* = .{ .arena = self.state.allocator() };
        return b;
    }

    fn run(self: *Script, parts: []const []const u8) Run {
        const arena = self.state.allocator();
        const in = arena.alloc(u8, 64 * 1024) catch @panic("OOM");
        var len: usize = 0;
        for (parts) |part| {
            @memcpy(in[len..][0..part.len], part);
            len += part.len;
        }
        const input = arena.create(std.Io.Reader) catch @panic("OOM");
        input.* = .fixed(in);
        input.end = len;
        const output = arena.create(std.Io.Writer) catch @panic("OOM");
        output.* = .fixed(arena.alloc(u8, 64 * 1024) catch @panic("OOM"));
        const result = Client.init(input, output, .{
            .host = .no_verification,
            .ca = .no_verification,
            .alpn_protocols = self.alpn,
            .spki_pins = self.pins,
            .min_version = self.min_version,
            .read_buffer = arena.alloc(u8, Client.min_buffer_len) catch @panic("OOM"),
            .write_buffer = arena.alloc(u8, 64) catch @panic("OOM"),
            .entropy = &entropy,
            .realtime_now = .{ .nanoseconds = 0 },
        });
        return .{ .result = result, .sent = output.buffered() };
    }

    fn message(self: *Script, kind: tls.HandshakeType, body: []const u8) []const u8 {
        return self.bytes().int(u8, @backingInt(kind)).vector(u24, body).list.items;
    }

    fn record(self: *Script, kind: tls.ContentType, body: []const u8) []const u8 {
        return self.bytes().int(u8, @backingInt(kind)).int(u16, 0x0303).vector(u16, body).list.items;
    }

    fn extensions(self: *Script, list: []const Ext) []const u8 {
        const all = self.bytes();
        for (list) |ext| _ = all.int(u16, @backingInt(ext[0])).vector(u16, ext[1]);
        return self.bytes().vector(u16, all.list.items).list.items;
    }

    fn serverHello(self: *Script, client_hello: []const u8, random: [32]u8, suite: tls.CipherSuite, list: []const Ext) []const u8 {
        const body = self.bytes().int(u16, 0x0303).raw(&random).vector(u8, client_hello[39..71]);
        return self.message(.server_hello, body.int(u16, @backingInt(suite)).int(u8, 0).raw(self.extensions(list)).list.items);
    }

    fn share(self: *Script, group: tls.NamedGroup, key: []const u8) []const u8 {
        return self.bytes().int(u16, @backingInt(group)).vector(u16, key).list.items;
    }

    fn protocols(self: *Script, names: []const []const u8) []const u8 {
        const list = self.bytes();
        for (names) |name| _ = list.vector(u8, name);
        return self.bytes().vector(u16, list.list.items).list.items;
    }
};

const v13: Ext = .{ .supported_versions, "\x03\x04" };
const server_random: [32]u8 = @splat(0x5a);
const change_cipher_spec = "\x14\x03\x03\x00\x01\x01";

/// The data of one ClientHello extension.
fn clientExtension(hello: []const u8, kind: tls.ExtensionType) ?[]const u8 {
    var at: usize = 4 + 2 + 32 + 1 + 32;
    at += 2 + std.mem.readInt(u16, hello[at..][0..2], .big);
    at += 2 + 2; // null compression, extensions length
    while (at != hello.len) {
        const len = std.mem.readInt(u16, hello[at + 2 ..][0..2], .big);
        if (std.mem.readInt(u16, hello[at..][0..2], .big) == @backingInt(kind)) return hello[at + 4 ..][0..len];
        at += 4 + len;
    }
    return null;
}

/// The client's key for `group`, if it sent one.
fn clientShare(hello: []const u8, group: tls.NamedGroup) ?[]const u8 {
    var rest = clientExtension(hello, .key_share).?[2..];
    while (rest.len != 0) {
        const len = std.mem.readInt(u16, rest[2..4], .big);
        if (std.mem.readInt(u16, rest[0..2], .big) == @backingInt(group)) return rest[4..][0..len];
        rest = rest[4 + len ..];
    }
    return null;
}

fn serverKey() P256.KeyPair {
    return P256.KeyPair.generateDeterministic(@splat(9)) catch unreachable;
}

const spki_prefix = "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";

/// `testdata/leaf.crt` with the key of `serverKey`.
fn certificate(arena: std.mem.Allocator) []const u8 {
    const pem = @embedFile("testdata/leaf.crt");
    const begin = "-----BEGIN CERTIFICATE-----";
    const start = std.mem.indexOf(u8, pem, begin).? + begin.len;
    const text = pem[start..std.mem.indexOf(u8, pem, "-----END").?];
    const decoder = std.base64.standard.decoderWithIgnore("\r\n");
    const der = arena.alloc(u8, text.len) catch @panic("OOM");
    const len = decoder.decode(der, text) catch unreachable;
    const at = std.mem.indexOf(u8, der[0..len], spki_prefix).? + spki_prefix.len;
    der[at..][0..65].* = serverKey().public_key.toUncompressedSec1();
    return der[0..len];
}

fn serverPin() [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(spki_prefix ++ serverKey().public_key.toUncompressedSec1(), &digest, .{});
    return digest;
}

/// TLS 1.3 server handshake keys and transcript for one suite.
fn Server(comptime suite: tls.CipherSuite, comptime Aead: type, comptime Hash: type) type {
    const Hmac = std.crypto.auth.hmac.Hmac(Hash);
    const Hkdf = std.crypto.kdf.hkdf.Hkdf(Hmac);
    return struct {
        script: *Script,
        transcript: Hash = .init(.{}),
        secret: [Hash.digest_length]u8 = undefined,
        master: [Hash.digest_length]u8 = undefined,
        seq: u64 = 0,

        const Self = @This();
        const secret_key: [32]u8 = @splat(0x33);

        /// The transcript of a handshake that began with a HelloRetryRequest.
        fn retried(script: *Script, first: []const u8, request: []const u8) Self {
            var self: Self = .{ .script = script };
            var digest: [Hash.digest_length]u8 = undefined;
            Hash.hash(first, &digest, .{});
            self.transcript.update(script.message(.message_hash, &digest));
            self.transcript.update(request);
            return self;
        }

        /// ServerHello for the client's `group`, with the keys that follow it.
        fn hello(self: *Self, client_hello: []const u8, comptime group: tls.NamedGroup) []const u8 {
            const theirs = clientShare(client_hello, group).?;
            var ours_buf: [97]u8 = undefined;
            const ours: []const u8, const shared: []const u8 = switch (group) {
                .x25519 => .{
                    &X25519.recoverPublicKey(secret_key),
                    &(X25519.scalarmult(secret_key, theirs[0..32].*) catch unreachable),
                },
                .secp384r1 => blk: {
                    const P384 = std.crypto.ecc.P384;
                    const scalar: [48]u8 = @splat(0x33);
                    ours_buf = (P384.basePoint.mul(scalar, .big) catch unreachable).toUncompressedSec1();
                    const point = P384.fromSec1(theirs) catch unreachable;
                    const x = (point.mul(scalar, .big) catch unreachable).affineCoordinates().x.toBytes(.big);
                    break :blk .{ &ours_buf, self.script.bytes().raw(&x).list.items };
                },
                else => comptime unreachable,
            };
            const reply = self.script.serverHello(client_hello, server_random, suite, &.{ v13, .{ .key_share, self.script.share(group, ours) } });
            self.transcript.update(client_hello);
            self.transcript.update(reply);
            const zeroes: [Hash.digest_length]u8 = @splat(0);
            const empty = tls.emptyHash(Hash);
            const early = Hkdf.extract(&.{0}, &zeroes);
            const derived = tls.hkdfExpandLabel(Hkdf, early, "derived", &empty, Hash.digest_length);
            const agreed = Hkdf.extract(&derived, shared);
            self.secret = tls.hkdfExpandLabel(Hkdf, agreed, "s hs traffic", &self.transcript.peek(), Hash.digest_length);
            self.master = Hkdf.extract(&tls.hkdfExpandLabel(Hkdf, agreed, "derived", &empty, Hash.digest_length), &zeroes);
            return self.script.record(.handshake, reply);
        }

        fn seal(self: *Self, message: []const u8) []const u8 {
            self.transcript.update(message);
            const inner = self.script.bytes().raw(message).int(u8, @backingInt(tls.ContentType.handshake)).list.items;
            const out = self.script.record(.application_data, self.script.bytes().raw(inner).raw(&@as([Aead.tag_length]u8, @splat(0))).list.items);
            const sealed = @constCast(out);
            var nonce = tls.hkdfExpandLabel(Hkdf, self.secret, "iv", "", Aead.nonce_length);
            for (nonce[nonce.len - 8 ..], tls.int(u64, self.seq)) |*n, s| n.* ^= s;
            self.seq += 1;
            const key = tls.hkdfExpandLabel(Hkdf, self.secret, "key", "", Aead.key_length);
            Aead.encrypt(sealed[5..][0..inner.len], sealed[5 + inner.len ..][0..Aead.tag_length], inner, sealed[0..5], nonce, key);
            return sealed;
        }

        fn encryptedExtensions(self: *Self, list: []const Ext) []const u8 {
            return self.seal(self.script.message(.encrypted_extensions, self.script.extensions(list)));
        }

        /// Certificate, CertificateVerify and Finished.
        fn authenticate(self: *Self, scheme: tls.SignatureScheme) []const u8 {
            const s = self.script;
            const entry = s.bytes().vector(u24, certificate(s.state.allocator())).int(u16, 0).list.items;
            const cert = self.seal(s.message(.certificate, s.bytes().int(u8, 0).vector(u24, entry).list.items));
            const pad: [64]u8 = @splat(' ');
            const signed = s.bytes().raw(&pad).raw("TLS 1.3, server CertificateVerify\x00").raw(&self.transcript.peek()).list.items;
            var der: [P256.Signature.der_encoded_length_max]u8 = undefined;
            const signature = (serverKey().sign(signed, null) catch unreachable).toDer(&der);
            const verify = self.seal(s.message(.certificate_verify, s.bytes().int(u16, @backingInt(scheme)).vector(u16, signature).list.items));
            const finished_key = tls.hkdfExpandLabel(Hkdf, self.secret, "finished", "", Hmac.key_length);
            const finished = self.seal(s.message(.finished, &tls.hmac(Hmac, &self.transcript.peek(), finished_key)));
            return s.bytes().raw(cert).raw(verify).raw(finished).list.items;
        }

        /// Completes a handshake and returns both ends of the connection.
        fn connect(script: *Script) !Session {
            var self: Self = .{ .script = script };
            const reply = self.hello(script.run(&.{}).handshake(0), .x25519);
            const done = script.run(&.{ reply, self.encryptedExtensions(&.{}), self.authenticate(.ecdsa_secp256r1_sha256) });
            const client = try script.state.allocator().create(Client);
            client.* = try done.result;
            const context = self.transcript.peek();
            return .{
                .client = client,
                .sending = .{ .secret = tls.hkdfExpandLabel(Hkdf, self.master, "s ap traffic", &context, Hash.digest_length) },
                .receiving = .{ .secret = tls.hkdfExpandLabel(Hkdf, self.master, "c ap traffic", &context, Hash.digest_length) },
                .opened = done.sent.len,
            };
        }

        /// The server's side of an open connection.
        const Session = struct {
            client: *Client,
            sending: Keys,
            receiving: Keys,
            /// Bytes of the client's output opened so far.
            opened: usize,

            const Keys = struct {
                secret: [Hash.digest_length]u8,
                seq: u64 = 0,

                fn update(self: *Keys) void {
                    self.* = .{ .secret = tls.hkdfExpandLabel(Hkdf, self.secret, "traffic upd", "", Hash.digest_length) };
                }

                fn key(self: *const Keys) [Aead.key_length]u8 {
                    return tls.hkdfExpandLabel(Hkdf, self.secret, "key", "", Aead.key_length);
                }

                fn nonce(self: *Keys) [Aead.nonce_length]u8 {
                    var iv = tls.hkdfExpandLabel(Hkdf, self.secret, "iv", "", Aead.nonce_length);
                    for (iv[iv.len - 8 ..], tls.int(u64, self.seq)) |*n, b| n.* ^= b;
                    self.seq += 1;
                    return iv;
                }
            };

            /// Delivers one record to the client.
            fn send(self: *Session, kind: tls.ContentType, data: []const u8) void {
                const in = self.client.input;
                if (in.seek == in.end) {
                    in.seek = 0;
                    in.end = 0;
                }
                const inner_len = data.len + 1;
                const out = in.buffer[in.end..][0 .. 5 + inner_len + Aead.tag_length];
                var inner: [1024]u8 = undefined;
                @memcpy(inner[0..data.len], data);
                inner[data.len] = @backingInt(kind);
                out[0..5].* = "\x17\x03\x03".* ++ tls.int(u16, @intCast(inner_len + Aead.tag_length));
                Aead.encrypt(out[5..][0..inner_len], out[5 + inner_len ..][0..Aead.tag_length], inner[0..inner_len], out[0..5], self.sending.nonce(), self.sending.key());
                in.end += out.len;
            }

            /// Sends a KeyUpdate and changes the server's sending keys.
            fn updateKeys(self: *Session, request: tls.KeyUpdateRequest) void {
                self.send(.handshake, "\x18\x00\x00\x01" ++ [1]u8{@backingInt(request)});
                self.sending.update();
            }

            /// Lets the client read the records delivered so far, which carry no data.
            fn deliver(self: *Session) !void {
                while (self.client.input.bufferedLen() != 0) try self.client.reader.fillMore();
                try testing.expectEqual(@as(usize, 0), self.client.reader.bufferedLen());
            }

            /// Opens the client's next record, which must have this type and data.
            fn expect(self: *Session, kind: tls.ContentType, data: []const u8) !void {
                const rest = self.client.output.buffered()[self.opened..];
                try testing.expect(rest.len > 5);
                const len = std.mem.readInt(u16, rest[3..5], .big);
                const sealed = rest[5..][0 .. len - Aead.tag_length];
                var inner_buf: [tls.max_ciphertext_len]u8 = undefined;
                const inner = inner_buf[0..sealed.len];
                try Aead.decrypt(inner, sealed, rest[5 + sealed.len ..][0..Aead.tag_length].*, rest[0..5], self.receiving.nonce(), self.receiving.key());
                try testing.expectEqual(@backingInt(kind), inner[inner.len - 1]);
                try testing.expectEqualSlices(u8, data, inner[0 .. inner.len - 1]);
                self.opened += 5 + len;
            }

            /// The client's next record must be a KeyUpdate that asks for nothing.
            fn expectUpdate(self: *Session) !void {
                try self.expect(.handshake, "\x18\x00\x00\x01\x00");
                self.receiving.update();
            }

            fn expectNothing(self: *Session) !void {
                try testing.expectEqual(self.opened, self.client.output.end);
            }
        };
    };
}

const ChaChaServer = Server(.CHACHA20_POLY1305_SHA256, ChaCha, Sha256);
const AesServer = Server(.AES_256_GCM_SHA384, Aes256Gcm, std.crypto.hash.sha2.Sha384);

fn helloRetry(script: *Script, client_hello: []const u8, suite: tls.CipherSuite, list: []const Ext) []const u8 {
    return script.serverHello(client_hello, tls.hello_retry_request_sequence, suite, list);
}

test "a TLS 1.3 handshake completes with or without change_cipher_spec" {
    inline for (.{ ChaChaServer, AesServer }) |S| for ([_][]const u8{ "", change_cipher_spec, change_cipher_spec ++ change_cipher_spec }) |compat| {
        var script: Script = .init();
        defer script.deinit();
        var server: S = .{ .script = &script };
        const hello = server.hello(script.run(&.{}).handshake(0), .x25519);
        const client = try script.run(&.{ hello, compat, server.encryptedExtensions(&.{}), server.authenticate(.ecdsa_secp256r1_sha256) }).result;
        try testing.expectEqual(tls.ProtocolVersion.tls_1_3, client.tls_version);
        try testing.expectEqual(null, client.alpn_protocol);
    };
    // Any other content in the compatibility record is refused.
    var script: Script = .init();
    defer script.deinit();
    var server: ChaChaServer = .{ .script = &script };
    const hello = server.hello(script.run(&.{}).handshake(0), .x25519);
    try testing.expectError(error.TlsUnexpectedMessage, script.run(&.{ hello, "\x14\x03\x03\x00\x01\x02" }).result);
    try testing.expectError(error.TlsUnexpectedMessage, script.run(&.{ hello, "\x14\x03\x03\x00\x02\x01\x01" }).result);
}

test "messages after a TLS 1.3 ServerHello must be encrypted" {
    var script: Script = .init();
    defer script.deinit();
    var server: ChaChaServer = .{ .script = &script };
    const hello = server.hello(script.run(&.{}).handshake(0), .x25519);
    const plain = script.message(.encrypted_extensions, script.extensions(&.{}));
    // In the ServerHello's own record and in the next one.
    const joined = script.record(.handshake, script.bytes().raw(hello[5..]).raw(plain).list.items);
    try testing.expectError(error.TlsUnexpectedMessage, script.run(&.{joined}).result);
    try testing.expectError(error.TlsUnexpectedMessage, script.run(&.{ hello, script.record(.handshake, plain) }).result);
}

test "a HelloRetryRequest for a group gets one new key share" {
    inline for (.{ ChaChaServer, AesServer }) |S| for ([_][]const u8{ "", "\x00\x05chip!" }) |cookie| {
        var script: Script = .init();
        defer script.deinit();
        script.alpn = &.{"h2"};
        const suite: tls.CipherSuite = if (S == AesServer) .AES_256_GCM_SHA384 else .CHACHA20_POLY1305_SHA256;
        const first = script.run(&.{}).handshake(0);
        try testing.expect(clientShare(first, .secp384r1) == null);
        try testing.expect(clientExtension(first, .cookie) == null);
        const wanted: Ext = .{ .key_share, &tls.int(u16, @backingInt(tls.NamedGroup.secp384r1)) };
        const request = helloRetry(&script, first, suite, if (cookie.len == 0) &.{ v13, wanted } else &.{ v13, wanted, .{ .cookie, cookie } });
        const request_record = script.record(.handshake, request);

        const waiting = script.run(&.{ request_record, change_cipher_spec });
        try testing.expectError(error.TlsConnectionTruncated, waiting.result);
        const second = waiting.handshake(1);
        try testing.expectEqual(@as(usize, 2), waiting.records(.handshake));
        // Only the version of the first record is the compatible 3.1.
        try testing.expectEqualSlices(u8, "\x16\x03\x01", waiting.sent[0..3]);
        try testing.expectEqualSlices(u8, "\x16\x03\x03", waiting.sent[5 + first.len ..][0..3]);
        // Same hello but for the key share and the cookie (RFC 8446 4.1.2).
        try testing.expectEqualSlices(u8, first[4..][0 .. 2 + 32 + 33], second[4..][0 .. 2 + 32 + 33]);
        for ([_]tls.ExtensionType{ .supported_versions, .signature_algorithms, .supported_groups, .psk_key_exchange_modes, .application_layer_protocol_negotiation }) |kind|
            try testing.expectEqualSlices(u8, clientExtension(first, kind).?, clientExtension(second, kind).?);
        try testing.expectEqual(@as(usize, 2 + 4 + 97), clientExtension(second, .key_share).?.len);
        try testing.expect(clientShare(second, .secp384r1) != null);
        if (cookie.len == 0)
            try testing.expect(clientExtension(second, .cookie) == null)
        else
            try testing.expectEqualSlices(u8, cookie, clientExtension(second, .cookie).?);

        var server: S = .retried(&script, first, request);
        const hello = server.hello(second, .secp384r1);
        const flight = server.encryptedExtensions(&.{.{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) }});
        const done = script.run(&.{ request_record, change_cipher_spec, hello, flight, server.authenticate(.ecdsa_secp256r1_sha256) });
        try testing.expectEqualStrings("h2", (try done.result).alpn_protocol.?);

        // One retry is the limit.
        const again = script.record(.handshake, helloRetry(&script, second, suite, &.{ v13, .{ .cookie, "\x00\x01x" } }));
        const refused = script.run(&.{ request_record, again });
        try testing.expectError(error.TlsUnexpectedMessage, refused.result);
        try testing.expectEqual(@as(usize, 2), refused.records(.handshake));
    };
}

test "a HelloRetryRequest with only a cookie keeps the key shares" {
    var script: Script = .init();
    defer script.deinit();
    const first = script.run(&.{}).handshake(0);
    const largest = script.bytes().vector(u16, &@as([4096]u8, @splat('c'))).list.items;
    const request = helloRetry(&script, first, .CHACHA20_POLY1305_SHA256, &.{ v13, .{ .cookie, largest } });
    const request_record = script.record(.handshake, request);
    const second = script.run(&.{request_record}).handshake(1);
    try testing.expectEqualSlices(u8, clientExtension(first, .key_share).?, clientExtension(second, .key_share).?);
    try testing.expectEqualSlices(u8, largest, clientExtension(second, .cookie).?);
    var server: ChaChaServer = .retried(&script, first, request);
    const hello = server.hello(second, .x25519);
    _ = try script.run(&.{ request_record, hello, server.encryptedExtensions(&.{}), server.authenticate(.ecdsa_secp256r1_sha256) }).result;
}

test "bad HelloRetryRequests end the handshake without a second ClientHello" {
    var script: Script = .init();
    defer script.deinit();
    const first = script.run(&.{}).handshake(0);
    const group = struct {
        fn group(comptime g: tls.NamedGroup) Ext {
            return .{ .key_share, &comptime tls.int(u16, @backingInt(g)) };
        }
    }.group;
    const oversized = script.bytes().vector(u16, &@as([4097]u8, @splat('c'))).list.items;
    for ([_]struct { anyerror, []const Ext }{
        .{ error.TlsIllegalParameter, &.{v13} }, // changes nothing
        .{ error.TlsIllegalParameter, &.{ v13, group(.x25519) } }, // already has this share
        .{ error.TlsIllegalParameter, &.{ v13, group(.x25519), .{ .cookie, "\x00\x01x" } } },
        .{ error.TlsIllegalParameter, &.{ v13, group(.secp521r1) } }, // not offered
        .{ error.TlsIllegalParameter, &.{group(.secp384r1)} }, // no version
        .{ error.TlsIllegalParameter, &.{ .{ .supported_versions, "\x03\x03" }, group(.secp384r1) } },
        .{ error.TlsIllegalParameter, &.{ v13, group(.secp384r1), group(.secp384r1) } },
        .{ error.TlsIllegalParameter, &.{ v13, group(.secp384r1), .{ .server_name, "" } } },
        .{ error.TlsIllegalParameter, &.{ v13, .{ .cookie, oversized } } },
        .{ error.TlsDecodeError, &.{ v13, .{ .cookie, "\x00\x00" } } },
        .{ error.TlsDecodeError, &.{ v13, .{ .key_share, "\x00\x18\x00\x00" } } },
    }) |case| {
        const got = script.run(&.{script.record(.handshake, helloRetry(&script, first, .CHACHA20_POLY1305_SHA256, case[1]))});
        try testing.expectError(case[0], got.result);
        try testing.expectEqual(@as(usize, 1), got.records(.handshake));
    }
    // A message after the request in the same record.
    const request = helloRetry(&script, first, .CHACHA20_POLY1305_SHA256, &.{ v13, group(.secp384r1) });
    const joined = script.record(.handshake, script.bytes().raw(request).raw(request).list.items);
    try testing.expectError(error.TlsUnexpectedMessage, script.run(&.{joined}).result);
}

test "the ServerHello after a retry keeps the suite, the version and the group" {
    var script: Script = .init();
    defer script.deinit();
    const first = script.run(&.{}).handshake(0);
    const request = script.record(.handshake, helloRetry(&script, first, .CHACHA20_POLY1305_SHA256, &.{ v13, .{ .key_share, "\x00\x18" } }));
    const x25519: Ext = .{ .key_share, script.share(.x25519, &X25519.recoverPublicKey(@splat(0x33))) };
    const p384: Ext = .{ .key_share, script.share(.secp384r1, &(try std.crypto.ecc.P384.basePoint.mul(@splat(0x33), .big)).toUncompressedSec1()) };
    for ([_]struct { tls.CipherSuite, []const Ext }{
        .{ .AES_128_GCM_SHA256, &.{ v13, p384 } }, // same hash, other suite
        .{ .AES_256_GCM_SHA384, &.{ v13, p384 } },
        .{ .CHACHA20_POLY1305_SHA256, &.{ v13, x25519 } }, // a group of the first hello
        .{ .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, &.{} }, // TLS 1.2
    }) |case| {
        const hello = script.record(.handshake, script.serverHello(first, server_random, case[0], case[1]));
        try testing.expectError(error.TlsIllegalParameter, script.run(&.{ request, hello }).result);
    }
    const good = script.record(.handshake, script.serverHello(first, server_random, .CHACHA20_POLY1305_SHA256, &.{ v13, p384 }));
    try testing.expectError(error.TlsConnectionTruncated, script.run(&.{ request, good }).result);
    // Without a retry, a share for a group the client sent no key for.
    try testing.expectError(error.TlsIllegalParameter, script.run(&.{good}).result);
}

test "application protocols are offered in order and only offered ones accepted" {
    var script: Script = .init();
    defer script.deinit();
    try testing.expect(clientExtension(script.run(&.{}).handshake(0), .application_layer_protocol_negotiation) == null);
    {
        var server: ChaChaServer = .{ .script = &script };
        const hello = server.hello(script.run(&.{}).handshake(0), .x25519);
        const unsolicited = server.encryptedExtensions(&.{.{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) }});
        try testing.expectError(error.TlsAlpnMismatch, script.run(&.{ hello, unsolicited }).result);
    }
    script.alpn = &.{ "h2", "http/1.1" };
    const client_hello = script.run(&.{}).handshake(0);
    try testing.expectEqualStrings("\x00\x0c\x02h2\x08http/1.1", clientExtension(client_hello, .application_layer_protocol_negotiation).?);
    for ([_]struct { ?anyerror, ?[]const u8, []const Ext }{
        .{ null, null, &.{} },
        .{ null, "h2", &.{.{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) }} },
        .{ null, "http/1.1", &.{.{ .application_layer_protocol_negotiation, script.protocols(&.{"http/1.1"}) }} },
        .{ error.TlsAlpnMismatch, null, &.{.{ .application_layer_protocol_negotiation, script.protocols(&.{"h3"}) }} },
        .{ error.TlsAlpnMismatch, null, &.{.{ .application_layer_protocol_negotiation, script.protocols(&.{"h"}) }} },
        .{ error.TlsDecodeError, null, &.{.{ .application_layer_protocol_negotiation, script.protocols(&.{ "h2", "http/1.1" }) }} },
        .{ error.TlsDecodeError, null, &.{.{ .application_layer_protocol_negotiation, script.protocols(&.{}) }} },
        .{ error.TlsIllegalParameter, null, &.{
            .{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) },
            .{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) },
        } },
    }) |case| {
        var server: ChaChaServer = .{ .script = &script };
        const hello = server.hello(client_hello, .x25519);
        const extensions = server.encryptedExtensions(case[2]);
        const got = script.run(&.{ hello, extensions, server.authenticate(.ecdsa_secp256r1_sha256) }).result;
        if (case[0]) |err| try testing.expectError(err, got) else {
            const chosen = (try got).alpn_protocol;
            if (case[1]) |name| try testing.expectEqualStrings(name, chosen.?) else try testing.expectEqual(null, chosen);
        }
    }
}

test "a pinned server key is required before the handshake finishes" {
    const other: [32]u8 = @splat(0xee);
    for ([_]struct { bool, ?[]const [32]u8 }{
        .{ true, null },
        .{ true, &.{serverPin()} },
        .{ true, &.{ other, serverPin() } },
        .{ false, &.{other} },
        .{ false, &.{ other, @splat(0) } },
    }) |case| {
        var script: Script = .init();
        defer script.deinit();
        script.pins = case[1];
        var server: ChaChaServer = .{ .script = &script };
        const hello = server.hello(script.run(&.{}).handshake(0), .x25519);
        const got = script.run(&.{ hello, server.encryptedExtensions(&.{}), server.authenticate(.ecdsa_secp256r1_sha256) });
        if (case[0]) {
            _ = try got.result;
        } else {
            try testing.expectError(error.SpkiPinMismatch, got.result);
            // The server never gets a Finished.
            try testing.expectEqual(@as(usize, 0), got.records(.application_data));
        }
    }
    // A pin set that cannot match anything, or too much, is refused up front.
    var script: Script = .init();
    defer script.deinit();
    script.pins = &.{};
    try testing.expectError(error.EmptySpkiPinSet, script.run(&.{}).result);
    script.pins = &@as([Client.spki_pins_max + 1][32]u8, @splat(serverPin()));
    try testing.expectError(error.TooManySpkiPins, script.run(&.{}).result);
    try testing.expectEqual(@as(usize, 0), script.run(&.{}).sent.len);
}

test "the server's signature scheme must fit its key and the TLS version" {
    for ([_]tls.SignatureScheme{ .ecdsa_secp384r1_sha384, .rsa_pss_rsae_sha256, .ecdsa_sha1, .ed25519 }) |scheme| {
        var script: Script = .init();
        defer script.deinit();
        var server: ChaChaServer = .{ .script = &script };
        const hello = server.hello(script.run(&.{}).handshake(0), .x25519);
        try testing.expectError(error.TlsBadSignatureScheme, script.run(&.{ hello, server.encryptedExtensions(&.{}), server.authenticate(scheme) }).result);
    }
}

/// ServerHello, Certificate and a ServerKeyExchange signed by the P-256 key,
/// each in its own record, then ServerHelloDone.
fn tls12Flight(script: *Script, client_hello: []const u8, random: [32]u8, suite: tls.CipherSuite, comptime Scheme: type, list: []const Ext) []const u8 {
    const hello = script.serverHello(client_hello, random, suite, list);
    const entry = script.bytes().vector(u24, certificate(script.state.allocator())).list.items;
    const cert = script.message(.certificate, script.bytes().vector(u24, entry).list.items);
    const params = script.bytes().int(u8, 3).int(u16, @backingInt(tls.NamedGroup.x25519))
        .vector(u8, &X25519.recoverPublicKey(@splat(0x33))).list.items;
    const keys = Scheme.KeyPair.fromSecretKey(Scheme.SecretKey.fromBytes(serverKey().secret_key.bytes) catch unreachable) catch unreachable;
    const signed = script.bytes().raw(client_hello[6..38]).raw(&random).raw(params).list.items;
    var der: [Scheme.Signature.der_encoded_length_max]u8 = undefined;
    const signature = (keys.sign(signed, null) catch unreachable).toDer(&der);
    const scheme: tls.SignatureScheme = if (Scheme == P256) .ecdsa_secp256r1_sha256 else .ecdsa_secp384r1_sha384;
    const exchange = script.message(.server_key_exchange, script.bytes().raw(params).int(u16, @backingInt(scheme)).vector(u16, signature).list.items);
    return script.bytes().raw(script.record(.handshake, hello)).raw(script.record(.handshake, cert))
        .raw(script.record(.handshake, exchange)).raw(script.record(.handshake, script.message(.server_hello_done, ""))).list.items;
}

test "TLS 1.2 ECDSA keys sign only for ECDSA suites, with either hash" {
    const P256Sha384 = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, std.crypto.hash.sha2.Sha384);
    var script: Script = .init();
    defer script.deinit();
    const client_hello = script.run(&.{}).handshake(0);
    inline for (.{ P256, P256Sha384 }) |Scheme| {
        for ([_]tls.CipherSuite{ .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 }) |suite| {
            // The client answers with its key exchange and waits for the server's Finished.
            const got = script.run(&.{tls12Flight(&script, client_hello, server_random, suite, Scheme, &.{})});
            try testing.expectError(error.TlsConnectionTruncated, got.result);
            try testing.expectEqual(@as(usize, 1), got.records(.change_cipher_spec));
        }
        for ([_]tls.CipherSuite{ .ECDHE_RSA_WITH_AES_128_GCM_SHA256, .ECDHE_RSA_WITH_AES_256_GCM_SHA384, .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 }) |suite| {
            const got = script.run(&.{tls12Flight(&script, client_hello, server_random, suite, Scheme, &.{})});
            try testing.expectError(error.TlsBadSignatureScheme, got.result);
            try testing.expectEqual(@as(usize, 0), got.records(.change_cipher_spec));
        }
    }
    script.pins = &.{@splat(1)};
    const pinned = script.run(&.{tls12Flight(&script, client_hello, server_random, .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, P256, &.{})});
    try testing.expectError(error.SpkiPinMismatch, pinned.result);
}

test "TLS 1.2 is refused below the minimum and after a downgrade" {
    var script: Script = .init();
    defer script.deinit();
    const suite: tls.CipherSuite = .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    const client_hello = script.run(&.{}).handshake(0);
    try testing.expectEqualSlices(u8, "\x04\x03\x04\x03\x03", clientExtension(client_hello, .supported_versions).?);
    for ([_]struct { u8, anyerror }{
        .{ 0, error.TlsIllegalParameter }, // RFC 8446 4.1.3: TLS 1.1 or below
        .{ 1, error.TlsIllegalParameter }, // TLS 1.2
        .{ 2, error.TlsConnectionTruncated }, // an ordinary random
    }) |case| {
        const random = server_random[0..24].* ++ "DOWNGRD".* ++ [1]u8{case[0]};
        const got = script.run(&.{tls12Flight(&script, client_hello, random, suite, P256, &.{})});
        try testing.expectError(case[1], got.result);
    }

    script.min_version = .tls_1_3;
    const strict_hello = script.run(&.{}).handshake(0);
    try testing.expectEqualSlices(u8, "\x02\x03\x04", clientExtension(strict_hello, .supported_versions).?);
    const got = script.run(&.{tls12Flight(&script, strict_hello, server_random, suite, P256, &.{})});
    try testing.expectError(error.TlsVersionBelowMinimum, got.result);
    var server: ChaChaServer = .{ .script = &script };
    const hello = server.hello(strict_hello, .x25519);
    _ = try script.run(&.{ hello, server.encryptedExtensions(&.{}), server.authenticate(.ecdsa_secp256r1_sha256) }).result;
}

test "TLS 1.2 servers answer ALPN in the ServerHello" {
    var script: Script = .init();
    defer script.deinit();
    const suite: tls.CipherSuite = .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    const h2: Ext = .{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) };
    const plain = script.run(&.{}).handshake(0);
    try testing.expectError(error.TlsAlpnMismatch, script.run(&.{tls12Flight(&script, plain, server_random, suite, P256, &.{h2})}).result);
    script.alpn = &.{"http/1.1"};
    const offered = script.run(&.{}).handshake(0);
    try testing.expectError(error.TlsAlpnMismatch, script.run(&.{tls12Flight(&script, offered, server_random, suite, P256, &.{h2})}).result);
    script.alpn = &.{ "http/1.1", "h2" };
    const both = script.run(&.{}).handshake(0);
    try testing.expectError(error.TlsConnectionTruncated, script.run(&.{tls12Flight(&script, both, server_random, suite, P256, &.{h2})}).result);
}

test "damaged server flights fail without a crash" {
    var script: Script = .init();
    defer script.deinit();
    script.alpn = &.{ "h2", "http/1.1" };
    const first = script.run(&.{}).handshake(0);
    const request = script.record(.handshake, helloRetry(&script, first, .CHACHA20_POLY1305_SHA256, &.{ v13, .{ .key_share, "\x00\x18" }, .{ .cookie, "\x00\x03abc" } }));
    const flight = tls12Flight(&script, first, server_random, .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, P256, &.{
        .{ .application_layer_protocol_negotiation, script.protocols(&.{"h2"}) },
    });
    var prng: std.Random.DefaultPrng = .init(0x746c73);
    const random = prng.random();
    for ([_][]const u8{ request, flight }) |whole| {
        // Few rounds: each one generates the client's keys. The parsers alone
        // get many more in client_handshake.zig.
        for (0..40) |_| {
            var round: Script = .init();
            defer round.deinit();
            round.alpn = script.alpn;
            const damaged = try round.state.allocator().dupe(u8, whole);
            for (0..random.intRangeAtMost(usize, 1, 3)) |_| damaged[random.uintLessThan(usize, damaged.len)] = random.int(u8);
            const len = if (random.boolean()) damaged.len else random.uintLessThan(usize, damaged.len);
            if (round.run(&.{damaged[0..len]}).result) |_| return error.HandshakeWithoutFinished else |_| {}
        }
    }
}

test "a key update request is answered once, under the old keys, before the next data" {
    inline for (.{ ChaChaServer, AesServer }) |S| {
        var script: Script = .init();
        defer script.deinit();
        var session = try S.connect(&script);
        const client = session.client;
        // Records before, between and after updates check both sequence numbers.
        for (0..40) |round| {
            const requests = round % 4;
            for (0..requests) |_| session.updateKeys(.update_requested);
            if (round % 3 == 0) session.updateKeys(.update_not_requested);
            for ([_][]const u8{ "ping", "more" }) |text| {
                session.send(.application_data, text);
                try testing.expectEqualStrings(text, try client.reader.take(text.len));
            }
            // Reading never writes.
            try session.expectNothing();
            for ([_][]const u8{ "pong", "more" }, 0..) |text, i| {
                try client.writer.writeAll(text);
                try client.writer.flush();
                if (i == 0 and requests != 0) try session.expectUpdate();
                try session.expect(.application_data, text);
            }
            try session.expectNothing();
        }
    }
}

test "a key update answer leaves with a flush or a close, once" {
    var script: Script = .init();
    defer script.deinit();
    var session = try ChaChaServer.connect(&script);
    const client = session.client;
    try client.writer.flush();
    try session.expectNothing();
    session.updateKeys(.update_requested);
    try session.deliver();
    try client.writer.flush();
    try session.expectUpdate();
    try client.writer.flush();
    try session.expectNothing();
    // A request read while data waits in the write buffer precedes that data.
    try client.writer.writeAll("held");
    session.updateKeys(.update_requested);
    try session.deliver();
    try client.end();
    try session.expectUpdate();
    try session.expect(.application_data, "held");
    try session.expect(.alert, &tls.close_notify_alert);
    try session.expectNothing();
}

test "a flood of key update requests costs one answer" {
    var script: Script = .init();
    defer script.deinit();
    var session = try ChaChaServer.connect(&script);
    for (0..20) |_| {
        for (0..500) |_| session.updateKeys(.update_requested);
        try session.deliver();
    }
    try session.expectNothing();
    try session.client.writer.writeAll("x");
    try session.client.writer.flush();
    try session.expectUpdate();
    try session.expect(.application_data, "x");
    try session.expectNothing();
}

test "a key update that is malformed or does not end its record is refused" {
    for ([_]struct { Client.ReadError, []const u8 }{
        .{ error.TlsIllegalParameter, "\x18\x00\x00\x01\x02" },
        .{ error.TlsIllegalParameter, "\x18\x00\x00\x01\xff" },
        .{ error.TlsDecodeError, "\x18\x00\x00\x00" },
        .{ error.TlsDecodeError, "\x18\x00\x00\x02\x01\x01" },
        .{ error.TlsBadLength, "\x18\x00\x00\x01" },
        .{ error.TlsUnexpectedMessage, "\x18\x00\x00\x01\x01\x00" },
        .{ error.TlsUnexpectedMessage, "\x18\x00\x00\x01\x00\x18\x00\x00\x01\x00" },
        .{ error.TlsUnexpectedMessage, "\x18\x00\x00\x01\x01\x04\x00\x00\x00" },
    }) |case| {
        var script: Script = .init();
        defer script.deinit();
        var session = try ChaChaServer.connect(&script);
        session.send(.handshake, case[1]);
        try testing.expectError(error.ReadFailed, session.client.reader.fillMore());
        try testing.expectEqual(case[0], session.client.read_err.?);
        // A refused request is not answered.
        try session.client.writer.flush();
        try session.expectNothing();
    }
    // It may follow another message in its record.
    var script: Script = .init();
    defer script.deinit();
    var session = try ChaChaServer.connect(&script);
    session.send(.handshake, "\x04\x00\x00\x00\x18\x00\x00\x01\x01");
    session.sending.update();
    try session.deliver();
    try session.client.writer.flush();
    try session.expectUpdate();
}

test "a key update answer survives a failed write and shares the buffer with a full record" {
    var script: Script = .init();
    defer script.deinit();
    var session = try ChaChaServer.connect(&script);
    const client = session.client;
    session.updateKeys(.update_requested);
    try session.deliver();
    // `fetch` relies on a full record and the answer fitting one empty buffer.
    const whole = client.output.buffer;
    client.output.buffer = whole[0 .. client.output.end + Client.min_buffer_len - 1];
    const block: [tls.max_ciphertext_inner_record_len]u8 = @splat('b');
    try testing.expectError(error.WriteFailed, client.writer.writeAll(&block));
    try testing.expectError(error.WriteFailed, client.writer.flush());
    try session.expectNothing();
    client.output.buffer = whole[0 .. client.output.end + Client.min_buffer_len];
    try client.writer.writeAll(&block);
    try testing.expectEqual(@as(usize, 0), client.writer.end);
    try session.expectUpdate();
    try session.expect(.application_data, &block);
    try session.expectNothing();

    // A write buffer too large for the space behind the answer is not cut short.
    client.writer.buffer = try script.state.allocator().alloc(u8, Client.min_buffer_len);
    @memset(client.writer.buffer, 'f');
    client.writer.end = client.writer.buffer.len;
    session.updateKeys(.update_requested);
    try session.deliver();
    client.output.buffer = whole[0 .. client.output.end + Client.min_buffer_len];
    try testing.expectError(error.WriteFailed, client.writer.flush());
    const left = client.writer.end;
    try testing.expect(left != 0);
    client.output.buffer = whole;
    try client.writer.flush();
    try session.expectUpdate();
    try session.expect(.application_data, &@as([tls.max_ciphertext_inner_record_len]u8, @splat('f')));
    try session.expect(.application_data, client.writer.buffer[0 .. Client.min_buffer_len - tls.max_ciphertext_inner_record_len - left]);
    try session.expect(.application_data, client.writer.buffer[0..left]);
    try session.expectNothing();
}

test "sending keys change after 2^24 records without a request" {
    var script: Script = .init();
    defer script.deinit();
    var session = try AesServer.connect(&script);
    const client = session.client;
    client.write_seq = (1 << 24) - 1;
    session.receiving.seq = client.write_seq;
    for ([_]bool{ false, true, false }) |due| {
        try client.writer.writeAll("x");
        try client.writer.flush();
        if (due) try session.expectUpdate();
        try session.expect(.application_data, "x");
    }
    try session.expectNothing();
}
