# core-https

A standalone HTTPS consumer for the `core` profile. The `core` profile has no C dependencies, so it has no AWS-LC TLS. This example adds TLS from the Zig standard library and runs sluice's HTTP/1.1 client over it:

| Layer | API |
| --- | --- |
| Name lookup, TCP dial, ciphertext reader and writer | `std.Io.net.HostName.connect`, `std.Io.net.IpAddress.connect`, `std.Io.net.Stream.reader` / `.writer` |
| TLS, certificate chain and host name checks | `std.crypto.tls.Client`, `std.crypto.Certificate.Bundle` |
| HTTP/1.1 request encoding, response framing and size limits | `sluice.Transport`, `sluice.executeOnTransport` |

## Build and run

```sh
cd examples/core-https
zig build                       # sluice is built with .profile = .core; no C sources are compiled
zig build test                  # offline URL and dial-address parsing tests
./zig-out/bin/core-https https://example.com/
./zig-out/bin/core-https --ca-file ca.pem --connect 127.0.0.1:8443 https://service.internal.test:8443/healthz
```

On success the example prints `HTTP <status>`, a newline and the complete body. On failure it prints `core-https: <error>` to stderr and exits with status 1.

The package depends on sluice through `build.zig.zon` (`.path = "../.."`; use a `.url` and `.hash` elsewhere) and selects the profile in `build.zig`:

```zig
const sluice_dep = b.dependency("sluice", .{ .target = target, .optimize = optimize, .profile = .core });
// root module imports: .{ .name = "sluice", .module = sluice_dep.module("sluice") }
```

`main.zig` imports only `std` and `sluice`.

## What the example does

- **Host authentication.** The URL host must be a DNS name; IP literals are refused because the certificate check is a DNS name check. `--connect IP:PORT` (IPv4 or `[IPv6]`) only changes the TCP destination. SNI, `.host = .{ .explicit = url_host }` certificate checks and the `Host` header always use the URL host, so a loopback dial cannot weaken the name check. Without `--connect`, `HostName.connect` resolves the URL host and dials its addresses.
- **Request target.** The path and query go on the wire exactly as written in the URL, percent-encoding included. An empty path becomes `/`, so `https://host?x=1` requests `/?x=1`. The fragment is dropped.
- **Trust.** Without `--ca-file` the example loads the OS store with `Bundle.rescan`. With `--ca-file` it trusts only the PEM roots in that file, which suits a private CA. The caller owns the bundle and frees it with `defer bundle.deinit(gpa)`. The TLS client reads it only during the handshake.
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

## When the TLS profile is simpler

If AWS-LC is acceptable, build sluice with `.profile = .tls` and call `sluice.requestTls13(io, addr, .{ .server_name = "host", .cacert_pem_path = "ca.pem", .request = .{ ... } }, &wire, &resp)`. It handles the dial, a TLS 1.3 minimum, SNI, host name checks, CA files, client certificates, SPKI pinning, revocation lists and read and overall timeouts in one call. `addr` can be a loopback address while `server_name` keeps the real name. Its SSRF guard blocks loopback by default, so a loopback dial also needs `.request = .{ .ssrf_policy = .{ .allow_loopback = true } }`. Use this example when the build must stay free of C dependencies, for example on Windows or for a static pure-Zig binary.

## Fixture test

```sh
zig build && python3 fixture_test.py zig-out/bin/core-https
```

The test needs `python3`, the `openssl` command, a non-empty OS trust store and a hosts file that maps `localhost` to loopback. It uses no external network. It creates a throwaway CA, an unrelated CA and a certificate for `service.core-https.test`. A single-threaded server runs inside the test on an ephemeral `127.0.0.1` port and records the SNI, handshake result and request line of every connection. Each client run is in its own process group with a CPU limit and a wall-clock timeout, and is killed if it overruns. The test checks:

- the configured CA and the URL name are accepted over the loopback override, with matching SNI and `Host`;
- request targets: `?x=1` becomes `/?x=1`, a fragment-only URL requests `/`, and percent-encoded paths and queries are sent unchanged;
- complete bodies: a 40 KiB `Content-Length` body spanning several TLS records, a multi-chunk chunked body and a body ended by `close_notify`;
- reported failures: short `Content-Length` and chunked bodies (`Incomplete`), a TCP close without `close_notify` (`TlsConnectionTruncated`) and a body over `max_body_bytes` (`PayloadTooLarge`);
- rejections that reach this server, which records the SNI and a failed handshake and receives no request: a different URL name (`CertificateHostMismatch`), an unrelated CA (`TlsCertificateNotVerified`), the OS trust store (`TlsCertificateNotVerified`), and `localhost` resolved without `--connect` (`CertificateHostMismatch`).

Temporary files go to `$TMPDIR`.
