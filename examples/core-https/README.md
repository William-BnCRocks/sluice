# core-https

A standalone HTTPS consumer for the `core` profile. The `core` profile has no C dependencies, so it has no AWS-LC TLS. `sluice.fetch` covers the common case in one call; this example shows the layers below it. It adds TLS from the Zig standard library and runs sluice's HTTP/1.1 client over it:

| Layer | API |
| --- | --- |
| Name lookup, TCP dial, ciphertext reader and writer | `std.Io.net.HostName.connect`, `std.Io.net.IpAddress.connect`, `std.Io.net.Stream.reader` / `.writer` |
| TLS, certificate chain and host name checks | `std.crypto.tls.Client` (derived at build time with Sluice's certificate decoder and path policy, see [Certificate verification](#certificate-verification)), `std.crypto.Certificate.Bundle` |
| HTTP/1.1 request encoding, response framing and size limits | `sluice.Transport`, `sluice.executeOnTransport` |

## Build and run

```sh
cd examples/core-https
zig build                       # sluice is built with .profile = .core; no C sources are compiled
zig build test                  # offline unit tests: example, certificate policy and derive tool
./zig-out/bin/core-https https://example.com/
./zig-out/bin/core-https --ca-file ca.pem --connect 127.0.0.1:8443 https://service.internal.test:8443/healthz
```

On success the example prints `HTTP <status>`, a newline and the complete body. On failure it prints `core-https: <error>` to stderr and exits with status 1.

The package depends on sluice through `build.zig.zon` (`.path = "../.."`; use a `.url` and `.hash` elsewhere) and selects the profile in `build.zig`:

```zig
const sluice_dep = b.dependency("sluice", .{ .target = target, .optimize = optimize, .profile = .core });
// root module imports: .{ .name = "sluice", .module = sluice_dep.module("sluice") }
```

`main.zig` imports `std`, `sluice` and `tls_client`, the TLS client that `build.zig` derives from the compiler's own `lib/std`.

## What the example does

- **Host authentication.** The URL host must be a DNS name; IP literals are refused because the certificate check is a DNS name check. `--connect IP:PORT` (IPv4 or `[IPv6]`) only changes the TCP destination. SNI, `.host = .{ .explicit = url_host }` certificate checks and the `Host` header always use the URL host, so a loopback dial cannot weaken the name check. An absolute DNS name keeps its trailing dot for lookup and HTTP. SNI and the certificate check omit that dot. Without `--connect`, `HostName.connect` resolves the URL host and dials its addresses.
- **Request target.** The path and query go on the wire exactly as written in the URL, percent-encoding included. An empty path becomes `/`, so `https://host?x=1` requests `/?x=1`. The fragment is dropped.
- **Trust.** By default the client uses operating-system trust. With `--ca-file`, the PEM file supplies all permitted roots. A server whose issuer is absent from that file fails verification even if the OS trusts it. Both modes verify the URL host on the connection that carries the request. The caller owns the `Roots` returned by `loadTrust`. Share it across handshakes and call `roots.deinit()` after the last one finishes.
- **Buffers.** The ciphertext reader and writer and the plaintext read buffer each hold `std.crypto.tls.Client.min_buffer_len` bytes, one full TLS record. The plaintext write buffer is 4 KiB. `Connection` points into its own fields, so open it in place and do not move it.
- **Flushing.** Each write runs `tls_client.writer.flush()` to seal plaintext into records, then `stream_writer.interface.flush()` to send the ciphertext. Neither layer flushes on its own. `close` sends `close_notify` with `tls_client.end()`, flushes it and closes the socket.
- **Reads.** The transport returns plaintext that is already decrypted before it reads another record. `peekGreedy` and `toss` do this; `Reader.readVec` can block for more input after a partial copy. The TLS reader reports end of stream only after `close_notify`; a TCP close without it is `TlsConnectionTruncated`.

## Complete bodies and limits

`executeOnTransport` returns only a complete body: exactly `Content-Length` bytes, a chunked body through its last chunk and trailers, or, with neither header, everything up to `close_notify`. It returns `Incomplete` when the stream ends early and `PayloadTooLarge` when the body exceeds `max_body_bytes`. Responses to `HEAD`, `1xx`, `204` and `304` have no body.

The caller contract:

- `resp_buf` holds the response head and the decoded body, and the returned `ClientResponse` borrows it. Size it as `sluice.http_wire.header_bytes_max + max_body_bytes` (`response_buffer_len` here) so that `max_body_bytes` is the only body limit; a smaller buffer also ends in `HeadersTooLarge` or `PayloadTooLarge`.
- `wire_scratch` must hold the encoded request; it is wiped after the write.
- `read_timeout_ms`, `write_timeout_ms` and `total_timeout_ms` in `RequestOptions` are applied by sluice's own TCP helpers, not by `executeOnTransport`. A custom `Transport` such as this one owns its time limits.

This example sets no time limits. A peer that stalls without closing keeps it waiting. Run it under a supervisor that kills it (as the fixture test does), or run the fetch as an `std.Io` task and cancel it.

`HostName.connect` dials every address the name resolves to. For URLs from untrusted input, resolve with `HostName.lookup`, check each address with `sluice.client.isSsrfBlockedWithPolicy`, and pass an allowed one as the dial address.

## Certificate verification

The example imports Sluice's `verified_tls_client` module, the standard `std.crypto.tls.Client` interface. Sluice's build derives it in the build cache from the installed compiler's `lib/std/crypto/tls/Client.zig` with `packages/tls/derive_client.zig`. The tool accepts only the audited Zig 0.17.0 and 0.17.1 source; a changed source digest stops the build until the new implementation has been reviewed. The compiler installation stays untouched. Each changed line in the derived file is marked `sluice`.

`packages/tls/certificate_policy.zig` sits between the handshake and Zig's certificate parser. Zig's parser follows DER offsets without bounds checks, never compares a certificate's two signature algorithm fields and selects fields by tag number alone. So every certificate the client uses, each one the server sends and the trust anchor that ends the path, is decoded first with a bounds-checked, strict DER decoder. Zig then parses the same isolated bytes, and every field it returns must be the exact byte range the decoder found. Zig still verifies each signature, validity period and the host name.

Supported certificates (anything else is refused with `TlsCertificateNotVerified`):

- X.509 v3 with definite, minimal DER lengths, at most 64 KiB, and identical inner and outer signature algorithm identifiers.
- RSA keys of exactly 2048, 3072 or 4096 bits (the modulus's top bit is set), P-256 and P-384 keys as uncompressed points, Ed25519 keys.
- Signatures with RSA PKCS #1 v1.5 or ECDSA over SHA-256, SHA-384 or SHA-512, or Ed25519. A trust anchor's own signature is never checked, so an anchor may also be a SHA-1 RSA self-signed root. RSA-PSS keys and signatures, P-521 and SHA-1 or SHA-224 signatures on server-sent certificates are refused.
- UTCTime or GeneralizedTime validity in whole seconds UTC; serial numbers of at most 20 bytes; subject and issuer attributes with string values.
- subjectAltName entries carrying their exact context-specific tag. DNS and IP entries, the only ones used for host names, are fully examined: DNS names must be RFC 1123 host names in ASCII (letters, digits, inner hyphens, no trailing dot) with an optional whole leftmost `*` label above at least two labels, and IP addresses must be 4 or 16 bytes. One malformed DNS or IP entry rejects the certificate. Other entry types (otherName, email, X.400, directory name, EDI party, URI, registered ID) are checked only for their tag and DER length; their contents are not examined.
- An empty subject only together with a critical subjectAltName (RFC 5280 4.1.2.6).

Path policy:

- Every issuing certificate, including the selected trust anchor, must be a CA, must allow keyCertSign when key usage is present and must permit the number of intermediate CAs below it. Self-issued intermediates do not count.
- The leaf must not be a CA. When key usage is present it must allow digitalSignature and must not allow keyCertSign.
- Extended key usage must permit TLS server authentication (or any purpose) whenever it is present, on the leaf and on every issuer.
- The host name is matched only against DNS and IP subjectAltName entries. A leaf without one is refused; the subject common name is never used.
- Unknown critical extensions, duplicate extensions, name constraints, policy mappings, policy constraints, inhibit anyPolicy, and the obsolete subjectAltName (2.5.29.7) and basicConstraints (2.5.29.10) identifiers are refused, critical or not. A critical subjectAltName may only hold DNS and IP entries.

The same checks apply with `--ca-file` and with system trust on Windows, Linux and macOS. With an explicit CA file only its anchors participate. Under system trust, Windows can retrieve a missing root; the client then reloads the system roots and accepts the chain only if the refreshed anchor passes the same anchor policy and signs the last certificate. When several anchors share a subject name, only the one Zig's bundle returns is considered. Zig's `Certificate.Bundle` loads the CA file and the system store itself; those are local, trusted inputs, and only the anchor that ends a path goes through the strict decoder. The system store is loaded by `rescanSystemRoots`, which the derived client exports and uses for its Windows refresh. It calls `Bundle.rescan` except on Windows, where Zig 0.17's loader can abort on an allocation or parse error with a certificate context still open; there it walks the same `ROOT` store, frees each context exactly once and leaves the bundle empty on error.

The derived client also guards three handshake steps. Zig's RSA handshake verifier copies the signature into a modulus-sized array without comparing lengths, so an RSA signature in CertificateVerify or ServerKeyExchange must be exactly as long as the modulus. The stock client offers the Ed25519 signature scheme and contains its verifier, but rejects it before verification with `TlsBadSignatureScheme`; the derived client checks every signature scheme against the server's key, the cipher suite and the TLS version in one place, which accepts Ed25519 keys. TLS 1.3 servers may not sign with RSA PKCS #1 v1.5. Zig computes ECDH over P-256 and P-384 with `mulPublic`, a variable-time multiplication meant for public scalars; the derived client uses the constant-time `mul`, because the scalar is the connection's secret key.

`packages/tls/client_handshake.zig` adds what Zig's client lacks:

- ECDHE_ECDSA cipher suites for TLS 1.2 (AES-GCM and ChaCha20-Poly1305), so every supported key type works with TLS 1.2 and 1.3. The server key must match the suite's key type.
- One HelloRetryRequest, with a cookie of at most 4 KiB. The first ClientHello carries keys for X25519MLKEM768, X25519 and P-256; a server that accepts only P-384 costs one more round trip.
- Application protocol negotiation: `.alpn_protocols` offers a list and `client.alpn_protocol` holds the server's choice. An answer that was not offered fails with `TlsAlpnMismatch`.
- `.min_version = .tls_1_3` refuses older servers. The default accepts TLS 1.2 and checks the marks that TLS 1.3 servers leave when somebody forces a downgrade.
- `.spki_pins` requires one of up to 16 SHA-256 digests of the server certificate's SubjectPublicKeyInfo, after the path and host name checks. Pins of intermediate or root keys never match.
- TLS 1.3 key updates: a server's request is answered ahead of the next record sent, where Zig's client changes keys without telling the server. The client also changes its own sending keys after 2^24 records, within the AES-GCM limit of RFC 8446 section 5.5.

These rules are deliberately narrower than a browser's. They can reject legitimate chains, for example those that need name constraints, certificate policies, a CN-only server certificate, underscores in DNS names or algorithms outside the list above. The fixture suite can verify a switch to the stock client once Zig provides equivalent checks.

## When the TLS profile is simpler

If AWS-LC is acceptable, build sluice with `.profile = .tls` and call `sluice.requestTls13(io, addr, .{ .server_name = "host", .cacert_pem_path = "ca.pem", .request = .{ ... } }, &wire, &resp)`. It handles the dial, a TLS 1.3 minimum, SNI, host name checks, CA files, client certificates, SPKI pinning, revocation lists and read and overall timeouts in one call. `addr` can be a loopback address while `server_name` keeps the real name. Its SSRF guard blocks loopback by default, so a loopback dial also needs `.request = .{ .ssrf_policy = .{ .allow_loopback = true } }`. Use this example when the build must stay free of C dependencies, for example on Windows or for a static pure-Zig binary.

## Fixture test

```sh
zig build && python3 fixture_test.py zig-out/bin/core-https
```

The test needs `python3`, the `openssl` command, a non-empty OS trust store and a hosts file that maps `localhost` to loopback. It uses no external network. It creates a throwaway CA, an unrelated CA, an EC and an Ed25519 certificate for `service.core-https.test` directly under the CA, and an intermediate CA that allows no further CA below it with an RSA server certificate, a server certificate for client authentication only and a sub-intermediate below it. `openssl verify -purpose sslserver` judges each chain first and must accept the normal ones and reject the others. It also judges the committed fixtures of `certificate_policy.zig`, public PEM certificates in `packages/tls/testdata/*.crt` that `packages/tls/testdata/generate.sh` regenerates with throwaway keys. Single-threaded servers run inside the test on ephemeral `127.0.0.1` ports and record the SNI, handshake result and request line of every connection. Each client run has a wall-clock timeout and is killed if it overruns. The test checks:

- the configured CA and the URL name are accepted over the loopback override, with matching SNI and `Host`;
- request targets: `?x=1` becomes `/?x=1`, a fragment-only URL requests `/`, and percent-encoded paths and queries are sent unchanged;
- complete bodies: a 40 KiB `Content-Length` body spanning several TLS records, a multi-chunk chunked body and a body ended by `close_notify`;
- reported failures: short `Content-Length` and chunked bodies (`Incomplete`), a TCP close without `close_notify` (`TlsConnectionTruncated`) and a body over `max_body_bytes` (`PayloadTooLarge`);
- rejections that reach this server, which records the SNI and a failed handshake and receives no request: a different URL name (`CertificateHostMismatch`), an unrelated CA (`TlsCertificateNotVerified`), the OS trust store (`TlsCertificateNotVerified`), and `localhost` resolved without `--connect` (`CertificateHostMismatch`);
- an Ed25519 server key signing the TLS 1.3 CertificateVerify is accepted, and rejected under the unrelated CA (`TlsCertificateNotVerified`);
- key exchange over P-256 and over P-384, each with a server limited to TLS 1.2 and to TLS 1.3;
- paths through the intermediate, with the server sending its intermediates: the RSA server is accepted with the CA file; the same chain is rejected under the unrelated CA (`TlsCertificateNotVerified`) and for a different name (`CertificateHostMismatch`); the client-authentication leaf and the CA below the intermediate are rejected before HTTP (`TlsCertificateNotVerified`). Zig's stock client checks neither of the last two.

The Windows CI job runs the unit tests, then temporarily trusts the fixture issuer on its disposable runner. It checks that system trust accepts the direct and intermediate servers, that an unrelated CA file rejects the server, and that system trust rejects the client-authentication leaf and the CA below the intermediate before HTTP, then removes the fixture root.

The case that the derived client exists for, an issuer the OS trusts that the CA file leaves out, needs a really OS-trusted certificate, so the offline test cannot cover it without changing a trust store. It is an opt-in check against a public site, and it only distinguishes the derived client from the stock one on Windows:

```sh
python3 fixture_test.py zig-out/bin/core-https --live-url https://example.com/
```

It expects the URL to be accepted with the OS roots and rejected with `TlsCertificateNotVerified` when `--ca-file` holds only the throwaway CA, both with name resolution and with `--connect` to a resolved address.
