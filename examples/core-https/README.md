# core-https

A standalone HTTPS consumer for the `core` profile. The `core` profile has no C dependencies, so it has no AWS-LC TLS. This example adds TLS from the Zig standard library on top of sluice's core transport:

| Layer | API |
| --- | --- |
| TCP dial and socket timeouts | `sluice.core_io.os_driver.TcpStream` |
| TLS, certificate chain and host name checks | `std.crypto.tls.Client`, `std.crypto.Certificate.Bundle` |
| HTTP/1.1 request encoding, response framing and size limits | `sluice.Transport`, `sluice.executeOnTransport` |

## Build and run

```sh
cd examples/core-https
zig build                       # sluice is built with .profile = .core; nothing is fetched
zig build test                  # offline URL and dial-address parsing tests
./zig-out/bin/core-https https://example.com/
./zig-out/bin/core-https --ca-file ca.pem --connect 127.0.0.1:8443 https://service.internal.test:8443/healthz
```

The package depends on sluice through `build.zig.zon` (`.path = "../.."`; use a `.url` and `.hash` elsewhere) and selects the profile in `build.zig`:

```zig
const sluice_dep = b.dependency("sluice", .{ .target = target, .optimize = optimize, .profile = .core });
// root module imports: .{ .name = "sluice", .module = sluice_dep.module("sluice") }
```

`main.zig` imports only `std` and `sluice`.

## What the adapter does

- **Host authentication.** `--connect IPV4:PORT` only changes the TCP destination. SNI, `.host = .{ .explicit = url_host }` certificate checks and the `Host` header always use the URL host. A loopback dial cannot weaken the name check.
- **Trust.** Without `--ca-file` the example loads the OS store with `Bundle.rescan`. With `--ca-file` it trusts only the PEM roots in that file, which suits a private CA. The caller owns the bundle and frees it with `defer bundle.deinit(gpa)`. The TLS client reads it only during the handshake in `Connection.open`.
- **Buffers.** The ciphertext reader and writer and the plaintext read buffer each hold `std.crypto.tls.Client.min_buffer_len` bytes, one full TLS record. The plaintext write buffer is 4 KiB. `Connection` points into its own fields, so open it in place and do not move it.
- **Flushing.** Each write runs `tls_client.writer.flush()` to seal plaintext into records, then `socket_writer.interface.flush()` to send the ciphertext. Neither layer flushes on its own. `close` sends `close_notify` with `tls_client.end()`, flushes it and closes the socket.
- **Reads.** The adapter hands back plaintext that is already decrypted before it reads another record. `peekGreedy` and `toss` do this; `Reader.readVec` can block for more input after a partial copy.
- **Limits.** One `--timeout-ms` value sets the socket send and receive timeouts and an overall deadline for the handshake plus the exchange. `executeOnTransport` enforces `max_body_bytes`. Truncation protection stays on, so a body delimited only by end-of-stream must end with `close_notify`.

The adapter dials IPv4 only. When it dials URLs from untrusted input, check the resolved address with `sluice.client.isSsrfBlockedWithPolicy` before connecting.

## When the TLS profile is simpler

If AWS-LC is acceptable, build sluice with `.profile = .tls` and call `sluice.requestTls13(io, addr, .{ .server_name = "host", .cacert_pem_path = "ca.pem", .request = .{ ... } }, &wire, &resp)`. It handles the dial, a TLS 1.3 minimum, SNI, host name checks, CA files, client certificates, SPKI pinning and revocation lists in one call. `addr` can be a loopback address while `server_name` keeps the real name. Its SSRF guard blocks loopback by default, so a loopback dial also needs `.request = .{ .ssrf_policy = .{ .allow_loopback = true } }`. Use this example when the build must stay free of C dependencies, for example on Windows or for a static pure-Zig binary.

## Fixture test

```sh
zig build && python3 fixture_test.py zig-out/bin/core-https
```

The test needs `python3` and the `openssl` command, and uses no external network. It creates a throwaway CA, an unrelated CA and a certificate for `service.core-https.test`. A single-threaded server runs inside the test on an ephemeral `127.0.0.1` port. The example process runs in its own process group with a CPU limit and a wall-clock timeout, and is killed if it overruns. The test checks four cases:

- the configured CA and the URL name are accepted over the loopback override;
- a different URL name fails with `CertificateHostMismatch`;
- an unrelated CA fails with `TlsCertificateNotVerified`;
- the system trust store rejects the throwaway CA.

No HTTP request reaches the server in the rejected cases. Temporary files go to `$TMPDIR`.
