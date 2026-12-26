# sluice

Composable, single-binary Zig 0.17+ networking and application server stack (`v0.4.0`).

`sluice` gives you a single-threaded, zero-allocation-hot-path event pump architecture (`StreamPump(comptime ByteFilter)`, `TcpPump`, and UDP `SluicePump`) with opt-in C protocol cores. Downstream projects can pick only the transport tier they need, from pure Zig with zero C dependencies and zero libc (`-Dprofile=core`, the default on every target) up to full in-process TLS 1.3 + HTTP/2 + QUIC/HTTP/3 (`-Dprofile=full`), while keeping deterministic `SimNet` replay and live `Poller` (`poll` / `WSAPoll`) on the same state machine.

## Opt-In Transport Profiles (`v0.4.0`)

**C is opt-in.** A build that asks for nothing is `core`: pure Zig, no libc, and no C dependency fetched.

> **Upgrading:** the default used to be `full` on every target except Windows. If you relied on the default for TLS, HTTP/2 or HTTP/3, pass `.profile = .full` (or `.tls` / `.h2`) to `b.dependency("sluice", ...)`, and `-Dprofile=full` to `zig build` in this repository. In a `core` build `sluice-server`, `sluice-client`, `sluice-load` and `sluice-audit` still compile, but they have no TLS and exit with an error.

All C dependencies (AWS-LC, `ngtcp2`, `nghttp3`) are marked `.lazy = true` in `build.zig.zon` and only fetched/compiled when enabled by `-Dprofile` (or granular `-Dc_cores`, `-Dtls`, `-Dquic` overrides). HTTP/2 is pure Zig in every profile; `-Dh2=false`, the default of `-Dprofile=tls`, keeps servers on HTTP/1.1:

| Profile | C Dependencies | Included Transports & Pumps |
| --- | --- | --- |
| `-Dprofile=core` (default) | None (0 C deps, 0 libc) | `Poller` (POSIX `poll` / Windows `WSAPoll`), `TcpPump`, UDP `SluicePump`, `HttpPump` (`StreamPump(PassThroughFilter)`: HTTP/1.1, `ws://`, SSE, streaming `BodySource`, `serveHttpPump`), `fetch` (HTTP and HTTPS), `requestHttp1`, `ChunkedDecoder`, `SseDecoder`, HTTP/2 sessions (`h2_session`) and cleartext HTTP/2 to proxy origins |
| `-Dprofile=tls` | AWS-LC only | Everything in `core` + `TlsPump` (`StreamPump(Tls13BioFilter)`: Memory-BIO TLS 1.3, `wss://`, zero-downtime `reloadPemFiles` / `rotateEphemeralLeaf` cert hot-swap, `serveTlsPump`), `requestTls13`, `LoopbackMtlsHarness`, SPKI SHA-256 pinning |
| `-Dprofile=h2` | AWS-LC only | Everything in `tls` + ALPN HTTP/2 stream multiplexing & streaming `BodySource` on `TlsPump` |
| `-Dprofile=full` | AWS-LC + `ngtcp2` + `nghttp3` | Full stack including QUIC v1 / HTTP/3 |

QUIC requires TLS and works independently of HTTP/2. Add `-Dquic=true` to the `tls` or `h2` profile. The server opens UDP for HTTP/3 only when `--h3-max` is positive or `--h3-once` is set. An unavailable UDP port fails startup before readiness. The one-shot HTTP/3 client returns `error.H3ResponseTooLarge` above 256 bytes. Use `http_wire.quic_h3.h3GetInto` with caller-owned storage for larger responses. `h3GetStatus` consumes the entire response without storing its body. The client's `timeout_ms` covers the handshake and the complete response.

```zig
// Example: consume sluice with TLS, HTTP/2 and HTTP/3 in build.zig
const sluice_dep = b.dependency("sluice", .{
    .target = target,
    .optimize = optimize,
    .profile = .full, // or .tls, .h2; omit for .core
});
exe.root_module.addImport("sluice", sluice_dep.module("sluice"));
```

### Offline & Hermetic Builds (Airgapped CI Containers)

For airgapped or `--network=none` CI containers:

1. **Zero-C-Dependency Profile (`-Dprofile=core`)**: Because AWS-LC, `ngtcp2`, and `nghttp3` are `.lazy = true`, building with `-Dprofile=core` requires **zero external dependency fetches** beyond the `sluice` source tree itself (can be consumed via `.path = "../sluice"` in `build.zig.zon` with zero network access).
2. **Pre-warmed Global Cache (`ZIG_GLOBAL_CACHE_DIR`) for TLS/H2/Full Profiles**: Pre-populate Zig's global cache directory once during container image build (`zig build --fetch=all`) and mount or set `ZIG_GLOBAL_CACHE_DIR` inside `--network=none` builds so `zig build` resolves all package hashes from `$ZIG_GLOBAL_CACHE_DIR/p` without network access:

```bash
# In airgapped / --network=none container with pre-populated ZIG_GLOBAL_CACHE_DIR:
ZIG_GLOBAL_CACHE_DIR=/opt/zig-cache zig build test -Dprofile=core --summary all
ZIG_GLOBAL_CACHE_DIR=/opt/zig-cache zig build test -Dprofile=full --summary all
```

### Static Release Builds & Zero-Environment AWS-LC (`-Daws-lc-no-getenv`)

Static `musl` release builds (for example `-Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -Dprofile=tls`) are the supported production form; native glibc builds link `libc` dynamically and are intended for local development.

Passing `-Daws-lc-no-getenv=true` (enabled by default on static `musl` release builds, overridable on any target) compiles out every `getenv()` read inside the bundled AWS-LC `libcrypto` and `libssl` archives (including `OPENSSL_ia32cap` / `OPENSSL_armcap` / `OPENSSL_ppccap` CPU capability overrides, `SSL_CERT_FILE` / `SSL_CERT_DIR` default-location lookups, the `openssl_console_open` TTY-detection override, and `AWSLC_CRYPTO_POLICY_FILE`) while keeping the X.509 default-path functions callable without consulting the process environment. Verify both ELF symbol elimination and `SSL_CERT_FILE` / `SSL_CERT_DIR` isolation with:

```bash
zig build aws-lc-no-getenv-test -Dprofile=tls -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe
```

Consumers that pin trust to an explicit CA bundle can avoid AWS-LC's default-path lookups (`SSL_CTX_set_default_verify_paths`) altogether by avoiding the following entry points (the only Sluice APIs that ever reach them):

- `tls.ctx.createClientCtx` when `use_default_verify_paths = true` (pass `use_default_verify_paths = false` when loading an explicit CA bundle).
- `client.requestTls13` / `client.requestTls13Streaming` when `verify_peer = true` and `cacert_pem_path == null` (pass an explicit `cacert_pem_path`).
- `http_wire.quic_h3.h3GetWithOptions` when `use_default_verify_paths` is `true` or `null` with `verify_peer = true` and `configure_tls == null`.
- `cmd/sluice-client` and `cmd/sluice-load` when `--cacert` is omitted and `--insecure` is not set.

`tls.ctx.createServerCtx`, `http_server.tls_filter`, `http_server.serve`, and `packages/pki` never call `SSL_CTX_set_default_verify_paths`.

### WebAssembly

The `brotli`, `certificate_policy`, `client_handshake`, `content_coding`, `http_framing`, `ip_identity`, `realtime` and `verified_tls_client` modules need no sockets, libc or C. There is no socket or transport layer on WebAssembly: move the bytes with your host's APIs.

```bash
zig build wasm-check                      # .wasm files in zig-out/wasm-check
zig build -Dtarget=wasm32-freestanding    # the same check, and nothing else is built
```

`wasm-check` compiles each module for `wasm32-freestanding`, analyzes its public functions and fails if a module links libc or C or the `.wasm` imports anything from its host. To hold another pure module to it, append its name to the list passed to `addWasmCheck` in `build.zig`.

`zig build c-free-check -Dtarget=<target>` fails if any step of that configuration compiles C, C++ or assembly or links libc. CI runs it for the default profile on Linux and macOS.

## Packages (12 Composable Modules)

| Package | Responsibility |
| --- | --- |
| `packages/core-io` | Cross-platform `Poller` (POSIX `poll` + Windows Winsock2 `WSAPoll`), `std.Io.net` TCP/UDP driver (`TCP_NODELAY`, `acceptIfReady`, `LISTEN_FDS` inherited socket adoption), pure-Zig zero-libc `TcpPump` and UDP `SluicePump`, batched sans-IO contract, fixed-capacity `TimerWheel`, deterministic `SimNet`, `PROXY` v2 binary parser, GSO coalescing planner, and QUIC-LB CID + `SO_REUSEPORT_ATTACH_BPF` steering (`/admin/io/offload`). |
| `packages/tls` | Runtime-swappable atomic `HostTlsPolicy`/`CertBundle`, `RevocationList`, opaque external `Signer` hook (HSM/TPM/KMS), and `secureZero` key wiping. |
| `packages/pki` | AWS-LC X.509 v3 Root CA -> Intermediate CA -> Server/Client Leaf builder (`BasicConstraints`, `KeyUsage`, `EKU`, `SAN`), BIO PEM export/import codec, SPKI & certificate SHA-256 pin verification (`verifySpkiPin`, `verifyCertPin`), reusable `LoopbackMtlsHarness`, and end-to-end mTLS 1.3 verification. |
| `packages/http-wire` | Strict RFC 9112 HTTP/1.1 request/response parser (`parseHttp1Head`, `parseHttp1HeadSpans`, `parseHttp1ResponseHead`), outbound request encoder (`encodeHttp1Request`), keep-alive-aware response head encoder (`encodeHttp1ResponseHead`), sans-IO `ChunkedDecoder` and `SseDecoder`, `multipart/form-data` iterator (`POST /upload`) and incremental `multipart.Reader`, C-free HTTP/2: HPACK (`hpack`), frame (`h2_frame`) and field-section (`field_rules`) codecs and a sans-IO session engine for servers and clients (`h2_session`), Zig 0.17 `Smith` fuzz targets, unified `ngtcp2`/`nghttp3` C core bindings, and live UDP QUIC/HTTP/3 drivers. |
| `packages/brotli` | Pure-Zig streaming brotli (RFC 7932) decoder as a `std.Io.Reader`, with limits on output bytes, expansion ratio and window. It has no socket, file or C dependency. The static dictionary comes from google/brotli (`licenses/brotli/LICENSE`). |
| `packages/content-coding` | Bounded decoding of `gzip`, `deflate`, `br` and `zstd` bodies over any `std.Io.Reader`, independent of the HTTP version. It checks headers and checksums that `std.compress` does not, and limits output, expansion ratio, window and stacked codings. |
| `packages/http-middleware` | Traversal-safe static path canonicalizer, `ETag`/`If-None-Match` + HTTP `Range` (`206`), `Accept-Encoding` (`zstd`/`br`/`gzip`), CORS, CSRF `Sec-Fetch-Site`, HSTS/`Alt-Svc` headers, constant-time HTTP request-body HMAC-SHA256 verifier (`verifyHmacSha256Header` with dual-key rotation), and fixed-capacity token-bucket rate limiter. |
| `packages/http-server` | `comptime`-unrolled `Server` router (`:param`, `/*`, `pre_route` middleware hook, custom `/healthz` & `/readyz`), unified `StreamPump(ByteFilter)`, pure-Zig `HttpPump`, Memory-BIO `TlsPump` (TLS 1.3, ALPN `h2`, `wss://`, SSE, streaming `BodySource`, cert hot-swap), `serveHttpPump`/`serveTlsPump`/`serveHttp1`/`serveTls` runners (with `SIGTERM`/`SIGINT` drain and `>64 KiB` `external_read_buf`), watermark load shedding (`503`), 0-RTT mutation guard (`425`), Admin API, and mTLS `PeerCert` authorization. |
| `packages/acme` | Sans-IO ACME v2 state machine, signed orders, challenge responders, renewal scheduling and validated certificate activation. The server uses HTTP-01. |
| `packages/client` | One-call HTTP and HTTPS `fetch` with pure-Zig TLS, hardened zero-heap outbound HTTP/1.1 & TLS 1.3 client (`requestHttp1`, `requestTls13`, `executeOnTransport`, `readResponseHead` with automatic `secureZero` wiping of outbound credential headers), `SsrfPolicy` (opt-in loopback/RFC 1918 while blocking `169.254.169.254`), Happy Eyeballs v2 (RFC 8305) interleaver, fixed-capacity connection pool, circuit breaker, SPKI pin verification, and mTLS config. |
| `packages/telemetry` | Pure-Zig W3C `traceparent` codec, drop-on-full `SpanRing`, fixed-bucket `LatencyHistogram`, multi-threaded `AtomicLatencyHistogram`, Prometheus text exposition formatter with custom metric family grouping (`formatPrometheusWithMetrics`), OTLP/HTTP JSON batch serializer, and opt-in bounded OTLP/HTTP span exporter (`otlp_export.SpanExporter`). |
| `packages/realtime` | RFC 6455 WebSocket `Sec-WebSocket-Accept` + bounded frame codec, multi-line SSE formatter (`formatSseEvent`, `formatSseComment`, `sse_response_headers`), and WHIP/WHEP (`POST /whip` -> `201 Created`) helpers. |
| `packages/webrtc` | Sans-IO WebRTC session adapter, STUN Binding responder (`--stun-max`, `--stun-port`) and a loopback TURN fixture (`GET /webrtc/turn-credentials`). The fixture uses a random per-run key and a one-hour lifetime measured from request admission. It does not provision a TURN server. |
| `packages/cluster` | Multi-node coordination (`/admin/cluster/*`): single-leader ACME renewal leases, 3-slot STEK rotation ring with `secureZero`, and monotonic mTLS revocation delta sync (`/admin/cluster/revoke-sync/:version/:serial`). |

### One-call HTTP and HTTPS client

`sluice.fetch` takes a URL and returns the complete response. It works in every
profile. TLS is Sluice's verified pure-Zig client, so the `core` profile needs
no C code.

```zig
var response: [256 * 1024]u8 = undefined;
const reply = try sluice.fetch(io, gpa, "https://example.com/items?limit=2", .{
    .headers = &.{.{ .name = "Accept", .value = "application/json" }},
}, &response);
// reply.status, reply.getHeader("content-type"), reply.body
```

- `response` holds the head and the decoded body. Set `response_sink` to stream
  a large body to a writer and `upload` to stream a request body.
- `https` servers are verified against the system trust store and the URL host.
  To avoid loading the store for each call, load it once with
  `FetchRoots.system` and pass `.trust = .{ .roots = &roots }`.
  `FetchRoots.only` trusts a private CA bundle instead.
- TLS 1.2 and 1.3 servers are accepted. `.min_tls_version = .tls_1_3` refuses
  older ones. `.spki_pins` takes 1 to 16 SHA-256 digests of the server
  certificate's DER SubjectPublicKeyInfo and fails with `SpkiPinMismatch`
  unless one matches. Pins add to the trust and host name checks and cover the
  server's own key only, never an intermediate's or root's.
- Every resolved address is checked. Loopback and private networks fail with
  `SsrfBlocked` unless `ssrf_policy` allows them.
- `connect_timeout_ms` (10 s) covers name resolution, connect and TLS handshake.
  `read_timeout_ms` (30 s) bounds each wait for the peer and `total_timeout_ms`
  (60 s) bounds the call. They fail with `ConnectTimeout`, `ReadTimeout` or
  `WriteTimeout`, and `TotalTimeout`. Builds that resolve names with
  `getaddrinfo` (glibc and macOS) report a timeout only after a lookup in
  progress returns.
- A server can refuse an upload early, for example with `413`. The call then
  returns that response with `early_upload_response` set and leaves the rest of
  the body unsent. A success before the whole body was sent fails with
  `IncompleteUpload`.
- `.content_decoding = .{}` decodes compressed responses; see
  [Compressed responses](#compressed-responses). Without it a body arrives as
  sent.
- Redirects are returned, not followed. Each call uses its own connection.
- `io` must support concurrency, as `std.Io.Threaded` does.

`sluice.Connection` opens the same authenticated stream for another protocol.
It offers `alpn_protocols` and reports the server's choice:

```zig
const conn = try gpa.create(sluice.Connection);
defer gpa.destroy(conn);
var path_buf: [256]u8 = undefined;
const url = try sluice.Url.parse("https://example.com/", &path_buf);
try conn.open(io, gpa, url, .{ .alpn_protocols = &.{ "h2", "http/1.1" } });
defer conn.close();
const protocol = conn.negotiatedProtocol() orelse "http/1.1";
// conn.writer(), conn.flush(), conn.reader(), conn.end()
```

A `Connection` has no time limits. Run its use in a task and cancel that task.

### Compressed responses

Set `content_decoding` in `FetchOptions` or `RequestOptions` to receive
responses in `gzip` (also `x-gzip`), `deflate`, `br` and `zstd`, and up to three
of them on top of each other. It is off by default.

- The request offers all four codings. An `Accept-Encoding` in `headers` is sent
  instead when there is one. A request with a `Range` asks for `identity`,
  because a part of an encoded body cannot be decoded.
- The headers stay as received: `Content-Encoding` names the original coding and
  `Content-Length` is the size before decoding. `ClientResponse.decoded` tells
  that the body was decoded, from which codings and from how many bytes.
- A body with any unsupported coding, at any place in the list, and the body of a
  206 response are passed on undecoded, with `decoded` null. More than three
  supported codings fail with `TooManyContentEncodings`. HEAD, 204 and 304
  responses have no body to decode. An empty body stays empty.
- `max_body_bytes` bounds the body as received and as completely decoded. The data
  between stacked codings is only held to the `content_coding.Options` limits,
  such as `max_output_bytes`. Decoding also fails above 1000 times the received
  size once the output exceeds 1 MiB (`ContentExpansionTooLarge`), and for windows above 8 MiB with `zstd` (RFC 9659)
  or 16 MiB with `br` (`ContentWindowTooLarge`). `content_coding.Options` changes
  these limits.
- Checksums and sizes are verified. Damaged bodies fail with `ContentTruncated`,
  `ContentCorrupt` or `ContentChecksumMismatch`, and data after the end with
  `ContentTrailingData` unless `trailing_data = .ignore`. A `response_sink` may have
  received a part of the body by then.
- `deflate` means the zlib format. Bare deflate data, which some servers send, is
  recognized and accepted.
- `zstd` uses the decoder of the Zig standard library, which has two limits. It
  is slow on literal-heavy data: about 12 MB/s in ReleaseFast for a file
  compressed at level 1, where libzstd reached over 600 MB/s. And a damaged frame
  without a checksum can decode to wrong bytes instead of failing. To leave `zstd`
  out, send your own `Accept-Encoding`, such as `gzip, deflate, br`.

`sluice.content_coding.Decoder` does this for any `std.Io.Reader` and does not
depend on the client or on the HTTP version. `sluice.brotli.Decompress` decodes
brotli alone.

### Streaming HTTP client bodies

Pass a reader and its byte length in `RequestOptions.upload`. The client writes the request head first. A completed upload consumes exactly the declared length in blocks that fit `wire_scratch`. An early rejection can return with unread bytes in the source. A short reader returns `error.EndOfStream`. A reader that can block needs its own cancellation or timeout. The live TCP and TLS clients check the exchange deadline between upload blocks. Use separate storage for the reader source, `wire_scratch`, and `head_buf`. To stream a download on a caller-owned transport, inspect the head before selecting a destination.

```zig
var head = try sluice.client.readResponseHeadOnTransport(transport, .{
    .method = .PUT,
    .host = host,
    .path = signed_target,
    .headers = signed_headers,
    .upload = .{ .reader = source, .length = file_size },
}, &wire_scratch, &head_buf);
if (head.status != 200) return error.UnexpectedStatus;
const bytes_written = try head.writeBodyTo(transport, sink, &wire_scratch, max_download_bytes);
try sink.flush();
```

With `requestHttp1` or `requestTls13`, set `response_sink.selectWriter` to inspect the final head and choose a writer while the connection is open. Set `max_body_bytes` to the download limit. The result reports `streamed_bytes`. The caller flushes the writer.

Keep the head buffer alive until the transfer finishes. The limit counts decoded bytes. Use a single outstanding request on the transport. A custom transport can supply `readAvailableFn` to detect an early response between upload blocks. Its optional `writeUploadFn` can poll for responses while a write waits for socket space. The built-in TCP and TLS transports do both. A framed response with surplus bytes already read returns `error.UnexpectedResponseBytes`. On a transfer error the sink can contain a partial body. Close a caller-owned connection after an upload rejection or when abandoning a response.

### Deterministic duplex streams

Use `sluice.core_io.SimStreamPair` to test code that reads and writes a TCP-like byte stream. The pair borrows a caller-provided buffer and divides it between the two directions.

```zig
var storage: [32]u8 = undefined;
var pair = try sluice.core_io.SimStreamPair.init(&storage);
const client = pair.endpoint(.a);
const server = pair.endpoint(.b);
const sent = try client.write("one");
std.debug.assert(sent == 3);
client.shutdownWrite();

var buf: [8]u8 = undefined;
const received = try server.read(&buf); // "one"
std.debug.assert(received == 3);
std.debug.assert(try server.read(&buf) == 0); // EOF
const replied = try server.write("ack"); // reverse direction is still open
std.debug.assert(replied == 3);
```

A write may accept only a prefix. When a direction fills, the next nonempty write returns `error.WouldBlock` until its peer reads. A nonempty read from an empty, open direction also returns `error.WouldBlock`. After `shutdownWrite()`, previously accepted bytes drain before EOF. Keep the pair at a stable address while endpoint handles exist.

Run `zig build test-native-pumps -Dprofile=core` to exercise the public `HttpPump` over loopback TCP. The client upgrades to WebSocket, waits for a pong between two fragments, checks the reassembled echo, and verifies that the close frame arrives before EOF. The regular test suite includes this check on Windows and Linux.

For packet-level tests, use `SimStream` over `SimNet`. Run the same half-close scenario against both simulators and loopback TCP, or replay a range of deterministic schedules with no sockets.

```sh
zig build test-core-io test-sim -Dprofile=core
zig build sim-check -Dprofile=core -- --seed 101
zig build sim-check -Dprofile=core -- --seed 0 --count 10000
```

Each seed starts two fresh runs. They transfer independent byte sequences in both directions through 64-byte rings, exercise short reads and writes, and check every delivered byte, ordered EOF, and packet accounting. A run must finish with both streams closed and the queue empty within 1,024 virtual ticks. The command prints a digest on success and a single-seed replay command on failure. It defaults to 64 seeds, or one when only `--seed` is given. Disjoint ranges can run on separate machines.

Use `dropNext(from, to, count)` for a burst of loss and `setLinkFaults` with `mtu_bytes` or `dup_pct` for directional size limits or packet copies. The original packet always gets the last available slot. Use `setNodeClockOffset` and `nodeNowNs` to change an application's view of time while delivery stays on the global clock. The new faults default to off and preserve the original seeded draw order.

Scheduled CI uses `--trace` to compare individual digests for 10,000 seeds across Debug and ReleaseSafe. Run `python3 tests/sim_mutations.py` on Linux to check that replay catches byte corruption, premature or missing EOF, EOF before FIN on an empty stream, and incorrect packet counters in disposable source copies. The replay driver is test-only and adds no installed binary.

## Binaries & Quick Start (Zig 0.17.1+)

```bash
# Test each opt-in transport profile
zig build test -Dprofile=core --summary all
zig build test -Dprofile=tls --summary all
zig build test -Dprofile=h2 --summary all
zig build test -Dprofile=full --summary all

# Run one test while editing; a filter that matches no test fails
zig build test-ingress -Dprofile=core -Dtest-filter="static response refused"

# Build all binaries (sluice-server, sluice-client, sluice-load, sluice-audit, sim-demo)
# with TLS, HTTP/2 and HTTP/3, which the commands below need
zig build -Dprofile=full -Doptimize=ReleaseFast

# Run direct-TLS 1.3 server (TlsPump, H1/H2, UDP QUIC/H3, UDP STUN, WS/SSE, WHIP/TURN, Multipart, ACME, Cluster, Offload, Static, Encoding, CORS/CSRF, RateLimit, PROXY v2, LISTEN_FDS, Admin/OTLP)
./zig-out/bin/sluice-server --port 8443 --h3-max 10 --stun-max 100 --stun-port 10000 --static-dir ./public --cert-dir ./certs

# Load test live TLS 1.3 HTTP/1.1, HTTP/2 (persistent keep-alive), and HTTP/3 (UDP QUIC v1)
./zig-out/bin/sluice-load --host 127.0.0.1 --port 8443 --path /healthz --proto h1 --keep-alive -c 8 -n 2000 --insecure
./zig-out/bin/sluice-load --host 127.0.0.1 --port 8443 --path /api/jobs/42 --proto h2 --keep-alive -c 8 -n 2000 --insecure
./zig-out/bin/sluice-load --host 127.0.0.1 --port 8443 --path /healthz --proto h3 -c 1 -n 10 --insecure

# Start a dedicated mTLS server (generates ./mtls/ca.pem, client.crt, client.key) and query it with sluice-client
./zig-out/bin/sluice-server --port 8444 --mtls-dir ./mtls
./zig-out/bin/sluice-client --host 127.0.0.1 --port 8444 --path /healthz -n 5 --allow-loopback --cacert ./mtls/ca.pem --cert ./mtls/client.crt --key ./mtls/client.key

# Serve mTLS from operator-provisioned material: ca.pem (client CA), server.crt (full chain), server.key
./zig-out/bin/sluice-server --port 8444 --mtls-provisioned-dir /etc/sluice/mtls

# Run ReleaseFast hot-path microbenchmarks & deterministic SimNet demo
zig build bench -Dprofile=full -Doptimize=ReleaseFast
zig build run -Dprofile=full

# Cross-compile for ARM64 Linux and macOS
zig build -Dprofile=full -Dtarget=aarch64-linux -Doptimize=ReleaseFast
zig build -Dprofile=full -Dtarget=aarch64-macos -Doptimize=ReleaseFast
```

The server runs one TCP pump. `--workers` sets the worker count for the routing simulation at `/admin/io/offload`.

For HTTP/1, `sluice-client` prints the final status line and decoded body. The final response must fit in an 8 KiB buffer including headers. Earlier responses and `sluice-load` samples stream to a discard sink with a 64 MiB body limit. Both tools reject incomplete responses. Load timings include draining the body, and a failed exchange counts as an error even if a 200 status arrived first.

After the TLS handshake, each HTTP/1 exchange has a 30-second deadline and a five-second limit on waiting for progress. The number of TLS records is unrestricted. If a complete response ends the session, `sluice-client -n` reconnects to the selected endpoint for the next request. It never replays an incomplete exchange.

### Accepting TLS 1.2 clients

HTTPS over TCP requires TLS 1.3 by default. For clients limited to TLS 1.2,
start `sluice-server` with `--tls-min-version 1.2` or set
`ingress.Config.tls_min_version` to `.tls1_2`. Clients that support TLS 1.3
can still negotiate it. The minimum applies to every SNI name on the listener
and survives certificate rotation. HTTP/3 always uses TLS 1.3.

Use `--tls-min-version 1.3` or `.tls1_3` to require TLS 1.3 explicitly.
Changing the minimum changes the TLS identity checked during handover.
If you pin the candidate identity, calculate it with the intended minimum.

### TLS termination for TCP services

Use [`sluice.ingress.tls_stream.Listener(capacity)`](packages/ingress/tls_stream.zig)
for a protocol that runs directly over TLS. Each named listener maps one exact
SNI hostname to a fixed plaintext TCP endpoint. After the handshake Sluice
immediately connects to that endpoint, so the service can send a greeting
before the client sends any application data. The relay adds no HTTP framing
or PROXY header and negotiates no HTTP ALPN. Keep the plaintext hop on a
trusted network. Protocols that upgrade a plaintext connection with STARTTLS
need a different endpoint.

Sluice checks for a route back to the listener during setup. For a wildcard
listener with a same-port upstream, it checks whether the OS can bind the
upstream address locally on an ephemeral port. The check never listens or
connects. If the host allows binding nonlocal addresses, use a specific
listen address or a different upstream port. Prepare a new generation
when the host's interface addresses change.

The [Linux loopback example](examples/tls-stream/main.zig) takes a PEM chain
and private key in the same bundle. With a TCP service on port 2525 and a
certificate covering `mail.example.com`, run

```sh
cd examples/tls-stream
zig build run -- --port 8465 --upstream-port 2525 \
  --sni-host mail.example.com --bundle /path/to/bundle.pem
```

Connect with `openssl s_client -connect 127.0.0.1:8465 -servername mail.example.com -quiet`.
TLS 1.3 is the default. To also accept TLS 1.2, pass `--tls-min-version 1.2`
to the example or set `Config.tls_min_version = .tls1_2`. A missing or
mismatched identity fails setup. Clients with absent or unknown SNI are
refused before an upstream connection is opened.

For embedded use, allocate each listener at a stable address and drive it
from one owner. The owner selects the certificate and key, calls
`initInPlace`, and keeps calling `step` for the lifetime of the listener.
The listener starts paused. Use `activate(io, expected_stamp)` after checking
the generation. Its stamp covers the name, bound and upstream endpoints,
SNI, public certificate chain, TLS policy, deadlines and capacity. The stamp
does not depend on time. On activation and resume, Sluice also checks the
current time against the validity period of each installed certificate.
An expired or not-yet-valid certificate returns `error.CertNotCurrentlyValid`.
Any failed activation leaves the listener in its previous state. The owner
remains responsible for rotating certificates before they expire.

Choose a capacity from 1 to 2,047 sessions. Each slot reserves two 16 KiB
relay buffers in addition to its TLS state. At capacity, the listener leaves
new clients in the kernel backlog until a slot opens. When one owner drives
several listeners, call `step(io, 0)` on each in turn or use short bounded waits.

`Config.timeouts` applies independently to each session. The defaults allow
10 seconds for the handshake, one second to connect to the upstream and
five minutes without activity. If the client disappears without a verified
`close_notify`, the relay requests a TCP reset so the service can detect
incomplete input.

If the client sends `close_notify` first, TLS 1.3 lets the relay continue
forwarding the upstream response. With TLS 1.2 the relay promptly attempts
to return `close_notify`, closes the client connection and discards the rest
of the response.

If the upstream reaches EOF first, the relay sends `close_notify` and keeps
accepting uploads, including bytes already in flight. TLS 1.3 permits the
client to keep sending ([RFC 8446 §6.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.1)).
TLS 1.2 requires the client to reply immediately with `close_notify` and
discard pending writes ([RFC 5246 §7.2.1](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.2.1)).

Once the relay verifies the client's `close_notify`, it preserves the upload
even if delivery to the client fails. This holds for both TLS versions and
either close order. Subject to session deadlines, the relay forwards all
verified bytes to a healthy upstream, sends FIN and discards any
undeliverable response until upstream EOF.

In open sessions, `idle_ms` and any hard drain deadline apply throughout.
After the response ends or the relay retires client output, `shutdown_ms`
limits the final wait for the client's `close_notify` or upstream EOF
(10 seconds by default). This limit applies only while both write queues
are empty. Successful writes restart the wait. Discarded bytes never
refresh it.

If the upstream finishes cleanly, `stats()` counts alert generation failures
under `tls_failures` and client delivery failures under `client_errors`.
An upstream failure, timeout or forced drain takes precedence. The counters
cover one generation and remain available until `deinit`.

For a Linux handover, give each process a copy of the same listening socket.
Pass the parsed `LISTEN_FDS` activation set to `initInPlace` with the exact
`LISTEN_FDNAMES` name and bound address. Your controller must allow at most
one acceptor per named listener. Prepare the candidate while the predecessor
is active. Confirm the predecessor has paused that listener before activating
the candidate with the verified stamp. Leave other listeners serving.

- On confirmed success, call `beginDrain` on the predecessor's listener.
  A draining generation cannot resume.
- If the candidate was known to be paused and explicitly rejects activation,
  it stays paused. Try to resume the predecessor with its saved stamp.
  If it resumes, retire the unused candidate.
- If the result is unknown, including when another process's reply is lost,
  keep the predecessor paused. A stamp, a timeout or a failed retry cannot
  prove the candidate stopped accepting. If the controller confirms that
  the exact candidate is active, it can proceed with the handover. To roll
  back, first confirm that the same candidate is paused, has drained or is
  gone with all accepting copies of its listening socket closed.
- If both generations are confirmed paused and neither can activate, keep
  stepping established sessions. Prepare and activate a new generation
  with a valid identity before draining both paused generations.

Keep stepping each draining generation until `isDrained()` before calling
`deinit`. Existing connections retain their original upstream until they
finish or `drain_timeout_ms` expires. Other listeners remain independent.

Run `zig build tls-stream-test -Dprofile=tls` on Linux with Python 3 and
OpenSSL. Add `-Dstream-test-rounds=100` to repeat the live handover.
After building the example, run the following from the repository root to
check saturation, 10,000 duplex exchanges with seeded fragments, and shutdown
with an active connection.

```sh
python3 tests/tls_stream_consumer.py examples/tls-stream/zig-out/bin/tls-stream --batches 10
```

### Certificate issuance and rotation

`--acme-server <host:port>` manages one `--acme-domain <name>` using HTTP-01. The issuer must serve `https://<host:port>/directory` and all order URLs on that same authority. The server accepts IPv4 addresses and `localhost`. Use `--acme-ca-file <pem>` for a private issuer. Forward HTTP-01 requests for the domain to `--http-listen` or an inherited HTTP socket. The account key and certificate generations persist in `--cert-dir` (default `.sluice-acme` when issuing).

On first start the server can serve a self-signed localhost certificate while it obtains the requested identity. It reuses a matching, valid ACME pair on restart. Renewal runs at two-thirds of the certificate lifetime, advanced by up to 5% of its lifetime using the leaf fingerprint. A failed attempt leaves the installed pair in place. Retries start after 60 seconds and double up to one hour. The retry delay resets on restart. The server prepares TCP and any active HTTP/3 context before publishing the new pair.

The issuer worker validates the pair and waits for the TCP pump to prepare the listener contexts. The worker then publishes the pair on disk. While it waits for the certificate directory lock or a filesystem sync, the pump continues serving the previous identity. Shutdown joins the worker before releasing either listener context.

Sluice checks the earliest expiry in the verified chain before publication and again before installing the prepared contexts. If the chain expires between those checks, the old listeners stay active. The worker restores the previous disk generation only if the expired publication still owns the current pointer. During shutdown a busy lock can prevent that last rollback attempt. Check the issuance error and the active generation before restarting in that case.

`GET /admin/acme/status` reports the state, error, installed generation, SHA-256 leaf fingerprint and `next_attempt_epoch` (Unix seconds or `null`). To renew immediately, send `POST /admin/acme/renew`. It returns 202 when queued, 409 while an order is active, 503 during drain, or 501 when no issuer is configured. Provisioned mTLS uses the separate reload flow below.

`--mtls-dir` is a loopback fixture. It generates a fresh CA, server identity and client identity, including the client private key, on every start. For deployed certificates use `--mtls-provisioned-dir`. Sluice only reads `ca.pem`, `server.crt` and `server.key` from that directory, never creates or writes anything there, and never needs a client key. Each file may be at most 16 KiB. `server.key` may be readable by its group but not writable by it, and must not be accessible to other users. On POSIX systems `ca.pem` and `server.crt` may be world-readable but must not be writable by their group or other users; on Windows these mode checks do not apply, so restrict the directory with its ACL. `ca.pem` and `server.crt` must contain only complete `CERTIFICATE` blocks separated by whitespace; LF and CRLF line endings both work. `server.key` must be exactly one unencrypted `PRIVATE KEY` (PKCS#8), `EC PRIVATE KEY` or `RSA PRIVATE KEY` block with only whitespace around it. Every block must decode to exactly one DER value with no bytes after it. Sluice never asks for a password: encrypted keys, including keys encrypted with an empty password, and certificate blocks with encryption headers are refused. Every certificate must be within its validity period. Each client CA in `ca.pem` must be a CA certificate (basic constraints, and `keyCertSign` when key usage is present). Each one is a trust anchor, so `ca.pem` may list only an issuing intermediate: clients issued under it are accepted, while clients of its issuer or of sibling CAs are not. `server.crt` may hold the leaf alone, or the leaf followed by its issuers, each a CA certificate that issued the one before it (matching name, key identifier, key usage and signature); the root may be omitted, and the server chain need not be issued by the client CA. A missing, partial or invalid set, a malformed, cut-off or trailing block or other text anywhere in `ca.pem` or `server.crt`, an expired, not-yet-valid or unlinked certificate, an encrypted or extra key block, a key that does not match the leaf certificate, or a combination with `--mtls-dir`, a certificate directory or `--acme-server` stops startup before the server listens. Startup and each certificate rotation read the three files as one snapshot, apply the same checks, and install those bytes on both TCP and QUIC; a rotation that fails a check is refused and the listeners keep serving the previous certificate and client CA. The directory is opened once, following a symbolic link, and every file is checked by name before and after the read: if the configured path, a link the files resolve through, or any file is replaced during the read, the set is read again, and after four changing reads the rotation is refused. Three separately replaced files carry no shared generation, so publish a complete staged directory atomically (for example by renaming a new symbolic link over the configured path) or finish installing every file before requesting a rotation. In this mode `POST /admin/acme/renew` only queues a rotation and answers `202` with `"queued":true`. `GET /admin/acme/status` then reports `"source":"provisioned"`, `rotations_requested`, `rotations_completed` (applied or refused), the TLS `generation` installed on both listeners, `active_cert` as `sha256:` followed by the SHA-256 of the installed DER leaf certificate, and `client_ca` as `sha256:` followed by the SHA-256 of the installed client CA certificates' DER encodings in file order (for a single CA, its certificate SHA-256). A refused rotation leaves `generation`, `active_cert` and `client_ca` unchanged. The value after any option, such as `--port` or `--admin-token-file`, may not be `--mtls-provisioned-dir`; that start fails instead of ignoring the identity source. On Linux, `zig build provisioned-mtls -Dprofile=full` stops and restarts the server and verifies the same clients over TCP and QUIC on both starts, then rotates the server certificate and, through staged generation directories, the client CA, checking new, retired and anonymous clients and refused rotations over TCP and QUIC.

To revoke a client certificate, use `POST /admin/revocations/add?serial=` or `POST /admin/cluster/revoke-sync/:version/:serial`. Both accept a nonzero decimal `u64` or a `0x`-prefixed serial of up to 40 hex digits, including leading zeros. Both revoke that serial under **every trusted client CA**. Invalid serials return `400` without changing state. Send one change per version starting at 1. A version gap returns HTTP 409 with `applied_version` and `expected_version`, leaving both the list and version unchanged. Replay from the expected version. Repeating a version at or below the applied version is a no-op, so never reuse a version for a different serial. Restart clears both the list and version. The sender must retain the ordered history for replay. Library callers should use `applyCheckedDelta` to distinguish `VersionGap` from a duplicate.

On mTLS listeners, every HTTP/1.1, HTTP/2 and HTTP/3 request admitted to dispatch checks the verified peer's full serial and issuer before CORS, authorization, proxying or handler execution. A revoked peer or an unavailable verified identity gets `403`, with an empty body for `HEAD`. A certificate without a common name or URI SAN is served with that name empty, but one whose common name has no UTF-8 form or contains a NUL byte, whose subjectAltName extension is repeated or cannot be decoded, or whose first nonempty URI SAN contains bytes outside visible ASCII, counts as an unavailable identity. A valid certificate with a common name over 127 bytes or a URI SAN over 256 bytes can still use ordinary routes. Handlers receive no client certificate in that case, and routes that require a certificate name deny access.

A revocation takes effect on the next request, including on an open TCP connection. HTTP/3 currently serves one request per QUIC connection. The TLS handshake and transport parsing precede dispatch, so malformed requests can get `400` before this check. Existing connections stay open, requests already admitted may finish, and upgraded WebSocket frames continue. Run `zig build provisioned-mtls -Dprofile=full` to exercise revocation with held HTTP/2 connections, fresh QUIC connections and an unaffected client.

`--static-dir` serves files up to 64 KiB over HTTP/1.1 and HTTP/2. Larger files receive 413. The HTTP/3 listener does not serve this directory. Both legacy and managed files support GET, HEAD, weak ETags and single byte ranges. With `If-Range`, the server sends the full representation because a weak ETag cannot establish a strong match.

### Quick Start: Reverse Proxy & Zig Library

Run `sluice-server` (built with `-Dprofile=full`) directly in front of an upstream service (one-liner or declarative JSON config):

```bash
# Instant HTTPS reverse proxy in front of localhost:3000
./zig-out/bin/sluice-server --port 8443 --upstream 127.0.0.1:3000

# Declarative host/path routing, ACME cert persistence, and systemd LISTEN_FDS
./zig-out/bin/sluice-server --config examples/systemd/sluice.example.json --cert-dir /var/lib/sluice/certs
```

### Route metrics

The authenticated `/metrics` scrape includes `sluice_route_request_duration_seconds`, a Prometheus histogram in seconds. Its `_count` series counts responses handed to the transport. Its buckets and sum measure elapsed time from admission by the request dispatcher through response handoff, including upstream wait time. For streaming responses the measurement ends at header and body-source handoff. `sluice_route_requests_canceled_total` counts failed handoffs separately. `sluice_response_failures_total` counts responses the transport refused, with `reason` set to `client_gone`, `not_ready`, `submit_failed`, `unsupported_body` or `write_failed`. `sluice_tcp_connections_active` reports the active TCP connections.

Proxy series use the configured host pattern, path prefix and upstream endpoint. A wildcard route has one series across all matching hosts and query strings. An upstream change creates a distinct series. Unchanged routes retain their counters through configuration reloads. The bounded registry keeps recently retired meters until their slots are needed and protects any meter with a request in flight.

The existing process-wide histogram remains available. Spans use a wall-clock start, a monotonic duration and the caller's valid W3C trace ID and parent span ID. These spans measure local work. The proxy forwards the caller's trace context unchanged, so the caller span is the parent of both the Sluice and upstream spans.

### Embedded transport options

For a listener behind a trusted proxy, `StreamPump.setProxyV2Mode(.required_v1_or_v2)` accepts either a PROXY v1 line (107 bytes maximum) or a v2 header. Keep untrusted clients off this listener. The existing v2-only mode and CLI flag remain strict. Embedded TLS callers can supply a zero-terminated `groups` preference list on the server or client configuration. Keep the list alive through context rotations. Query `negotiatedGroupId` on a live TLS pump connection or persistent TLS client after the handshake.

### OTLP span export

Spans are always available to operators through the authenticated `GET /admin/spans` pull endpoint, which drains a 64-span ring. Add `--otlp-endpoint URL` to also push every completed TCP and HTTP/3 request span to an OTLP/HTTP JSON collector. The two paths keep separate copies, so pulls keep working while push is enabled.

The endpoint syntax is `http://HOST[:PORT][/PATH]` or `https://HOST[:PORT][/PATH]`. HOST is a DNS name, a dotted-decimal IPv4 literal or a bracketed IPv6 literal. A name whose last label is numeric, such as `127.1`, `2130706433`, `0x7f.1` or `127.0.0.1.`, is refused, because the system resolver may read it as an IPv4 address that certificate verification would not see. PORT defaults to 4318 and PATH defaults to `/v1/traces`. `https` collectors are verified against the system root certificates and the host name by Sluice's `verified_tls_client`, the Zig standard TLS client with the shared certificate policy described in [examples/core-https](examples/core-https/README.md#certificate-verification). The roots are loaded by the first `https` attempt and kept; a failed scan, or one that finds no root, fails that attempt and is retried by the next, so roots installed later are picked up. `SpanExporter.trustOnly` replaces the system roots with the given anchors, and the system store is then never read, even when the bundle is empty. A trailing dot in HOST stays in `Host` and is left out of the TLS server name. An IP literal HOST is sent without a TLS server name and must appear as an IP address entry in the certificate's subject alternative names, compared byte for byte; DNS names and the common name are never matched against an address. The exporter uses roots installed on the host and does not fetch missing roots during an attempt.

Request handling never waits on DNS, and the server never resolves the collector name in its own process, because the system resolver cannot be interrupted. When the export worker needs addresses, it starts `sluice-server` again as a short-lived helper with a private first argument. The helper runs the normal system lookup and prints up to 8 IPv4 and IPv6 addresses. The worker reads them within the attempt timeout, then kills and reaps the helper, also on timeout, shutdown, malformed output or any other error. It waits only for that helper's own process, never for any child. A helper that cannot be executed is reported as a failed lookup and leaves no process or descriptor behind. On Linux the helper is started with raw system calls, on macOS with `posix_spawn` and on Windows with `CreateProcess`. At most one helper runs at a time. A helper whose parent dies ends itself at once, without exit handlers, once the attempt timeout has passed. The system lookup reports no TTL, so the addresses are reused for a fixed 30 seconds, or until a connection to them fails. A failed lookup is a failed attempt and is retried with the usual backoff. IP literals need no helper. Each attempt tries the addresses in turn, alternating IPv6 and IPv4, and gives each an equal share of the time left to establish its TCP connection. When an address uses up its share, the worker abandons it and continues with the next address in the same attempt. A connected address is committed: its TLS handshake, the request and the response may use the rest of the attempt, and no later address is dialed. The connection goes to the numeric address, but `Host`, the TLS server name and certificate verification use the configured name and port. Scoped and link-local IPv6 addresses cannot be passed on without their interface, so the helper leaves them out and an IPv6 literal endpoint must be a routable address without a zone.

Each span is named `METHOD ROUTE` for built-in routes such as `GET /healthz`, and `METHOD` alone for proxied, static and unmatched requests. A request that never produced a valid method is named `HTTP`. The pull endpoint returns the same names.

Request handling only copies the span into a 1024-span export queue. One background worker sends batches of up to 64 spans, or a partial batch after one second. `--otlp-timeout-ms` (default 2000) bounds each attempt: name resolution, connect, TLS, request write and reading the complete response, with a 16 KiB limit on the response body. A 2xx reply counts only once its body has fully arrived, as framed by `Content-Length` or chunked encoding, whose final `chunked` token is matched in any letter case. The body must be empty or a JSON `ExportTraceServiceResponse`. A reply without framing ends at connection close, so it counts only when its body is a complete JSON document; over `https` that close must be a TLS `close_notify`, and a bare TCP close is a failed attempt. Its `partialSuccess.rejectedSpans`, given as a string or a JSON integer, splits the batch into exported and collector-rejected spans. A partial success is never retried. A message with no rejected spans counts as a warning. A 2xx body that is malformed, too large, compressed or reports more rejected spans than were sent is counted as unconfirmed and is not retried. This includes a complete body in a content coding the server cannot decode, such as `br`. Such a coding does not hide the status, so a `400` with it is still dropped without a retry. A timeout, a stalled or truncated response or a connection failure is a failed attempt.

Status 429, 502, 503 and 504 are retried twice with exponential backoff from 250 ms to 5 s. A `Retry-After` given in seconds sets a longer delay, capped at 30 s; an HTTP date is ignored. The collector may receive a batch twice when a response is lost after the collector has accepted it. Other replies, including 408 and other 5xx statuses, drop the batch immediately. A full queue drops the newest span. Backoff persists across batches until the collector answers with 2xx, so an unavailable collector receives a bounded number of attempts. On shutdown the worker makes one final flush attempt if the collector is healthy and is canceled after the same timeout. Remaining spans are counted as dropped.

The authenticated `/metrics` scrape then includes `sluice_otlp_export_spans_total` with `outcome` set to `exported`, `collector_rejected`, `unconfirmed`, `dropped_queue_full` or `dropped_export_failed`. It also includes `sluice_otlp_export_failed_attempts_total`, `sluice_otlp_export_partial_success_warnings_total` and the `sluice_otlp_export_queue_spans` gauge, which counts queued and in-flight spans. Run `python3 tests/otlp_push.py zig-out/bin/sluice-server` against a TLS, H2 or full build to check delivery to a collector named `localhost` through resolver helpers that are children of the running server and are reaped while it runs, the original `Host`, complete and partial replies, pulls, a stalled and an unavailable collector, recovery and shutdown. A full build also accepts `--http3`, which needs `aioquic` and checks a span from an HTTP/3 request by its trace and parent IDs.

`zig build otlp-tls-test` runs `tests/otlp_tls.py`, which needs `python3` and the `openssl` command and uses no external network. It creates a throwaway CA, an unrelated CA and certificates for `collector.otlp-tls.test`, for `127.0.0.1` and for another address in a temporary directory and serves HTTPS on loopback. A test-only driver exports through the real exporter while trusting only that CA file through `SpanExporter.trustOnly`; no host or process trust store is read or changed. It checks a trusted POST with the URL name as SNI and `Host`, a chunked partial success, unframed bodies with and without `close_notify`, an unframed body that fills the 16 KiB limit across TLS records and one byte more, an `https://127.0.0.1` URL that sends no SNI and is refused for a certificate naming another address or only a DNS name, oversized, malformed and short replies, refusal of a different host name and of an unrelated root before any request, and, with a second address that must never be dialed, a handshake held past the connect share that still delivers and one held past the attempt that fails at its deadline.

For embedded OTLP/HTTP Protobuf export, use `telemetry.otlp_export.ProtoSpanExporter(queue_capacity, batch_max)` with span records, or `MetricExporter(queue_capacity, batch_max)` with `telemetry.otlp_proto.Point.gauge(name, time_ns, value)` and `Point.counter(name, start_ns, time_ns, total)`. Use Unix nanoseconds and cumulative integer counters. Use one consistent type per metric name. Each worker has its own queue and reports counts in spans or data points. An endpoint without a path selects `/v1/traces` or `/v1/metrics`. An explicit path wins. These workers send `application/x-protobuf` over HTTP and reuse the JSON worker's retry and shutdown rules. The CLI remains JSON and the workers do not use gRPC.

### Queued proxy scheduling

On managed upstream routes, `max_body_bytes` limits decoded request payload bytes. Zero forbids a body. Omission leaves the existing transport limits in effect. Known oversized uploads receive 413 before upstream dispatch. When a streamed upload crosses the limit, the upstream may already have seen a prefix. Sluice aborts that transfer without signaling successful completion. Applications should commit streamed data only after receiving the full body.

All HTTP proxy routes use the TCP origin scheduler. Each pump supports eight origins. Each origin has 16 private upstream connection slots and up to 512 request descriptors, including active transfers. Waiting requests keep FIFO order within their class across retries and route changes.

On managed routes, set `streaming: true` for long-lived requests that share an origin with ordinary traffic. The default is false. Only the route configuration selects this class. An ordinary route can still stream a response. A streaming route can occupy 14 private connections and borrow up to 16 more. Two private connections, two request descriptors and 8 KiB of private forwarding storage remain available to ordinary requests. Ordinary traffic can use the full lane. Existing responses are never evicted to free a slot. An ordinary request can pass a queued stream when the stream cannot use an available slot.

For example, these routes let an event subscription wait up to 30 seconds for a slot and then stay open as long as it makes progress. Other requests have a 15-second total budget.

```json
{"routes":[
  {"host":"app.example.test","path_prefix":"/events","upstream_host":"127.0.0.1","upstream_port":9001,"streaming":true,"queue_timeout_ms":30000,"idle_timeout_ms":5000},
  {"host":"app.example.test","upstream_host":"127.0.0.1","upstream_port":9001,"timeout_ms":15000}
]}
```

After 12 ms of demand above the private capacity, an origin can borrow up to 16 more slots from a pool of 32 shared across the pump. That raises the limit to 32 connections per origin and 160 per pump. The scheduler divides loans among competing origins according to current demand. Active transfers keep their slots until they finish. Idle loans can stay warm for 250 ms after pressure subsides and yield to competing demand sooner. Borrowed slots allocate memory on demand beyond the fixed scheduler budget. If allocation fails, the scheduler continues with the slots it already has.

Direct TCP requests keep their original destination and route generation. Old connections retire when idle, including connections that finish after a route update.

For managed `admission_target` routes, publish replacements only if they are trusted to handle requests already accepted for the matching host and path. Until a stream is granted, a route update cancels any unfinished dial and matches the original request again. The replacement requires a fresh grant under the new publication. A missing match or a switch to static or direct TCP service returns 503. An already expired request gets 504. A transfer with a granted stream drains on that stream unless revoked. Sluice never retries a previously attempted transfer across publications.

Route metrics attribute the request to the binding that accepted it, including time spent waiting through updates. A replacement does not start another observation or extend the request deadline.

The scheduler limits forwarding bytes separately. Each origin has a private 64 KiB slab and can borrow from 21 shared slabs, for 1,856 KiB total per pump. Forwarded requests occupy contiguous 512-byte pages until completion or cancellation, including retries. Small requests can fill a lane's 512 slots. Large requests or fragmentation can exhaust usable space earlier. A full queue or lack of a suitable span returns 503. The fixed scheduler fits in 6.5 MiB. An h2c connection acquires its own protocol buffers on first use and releases them on close. These buffers, TLS, the downstream pump and library allocations are additional costs.

When other origins consume all shared space, a fresh origin's private slab fits sixteen 4 KiB requests or three 20 KiB requests. The first three allocations prefer separate 20 KiB windows so two small requests cannot split the space needed by a third large request. A free upstream connection alone does not guarantee admission. This is a byte reservation per origin, with no reserved maximum-size buffer per connection.

The default pump accepts 64 simultaneous TCP clients. Choose 64, 128, 256 or 512 at build time with `-Dingress-clients`. Larger pumps reserve more memory per worker. HTTP/2 streams share TCP connections. The pump can wake on upstream data or admission control sockets while waiting for downstream traffic.

HTTP/1.1 WebSocket upgrades on TCP proxy routes with `allow_websocket` (including `--upstream`) bypass the queue. Sluice applies the route’s `strip_prefix`, `preserve_host` and `overwrite_forwarded` settings while preserving the query string and offered subprotocols. The upstream handles authentication and subprotocol negotiation. Direct upgrades with a request body, an invalid WebSocket handshake or an h2c upstream return `400`. Admission targets continue to use the scheduler.

To tunnel another HTTP/1.1 protocol, set `upgrade_protocol` on a direct TCP route. For example, these routes forward to a local control server.

```json
{"routes":[
  {"host":"control.example.com","path_prefix":"/ts2021","upstream_host":"127.0.0.1","upstream_port":8080,"upgrade_protocol":"tailscale-control-protocol"},
  {"host":"control.example.com","path_prefix":"/derp","upstream_host":"127.0.0.1","upstream_port":8080,"upgrade_protocol":"DERP"}
]}
```

Each route accepts one case-sensitive token of up to 64 bytes. The client must send a bodyless GET or POST with `Connection: Upgrade`. The origin must return HTTP/1.1 `101` with the same token and `Connection: Upgrade` before Sluice relays raw bytes. Other tokens follow ordinary HTTP forwarding with upgrade headers stripped. WebSocket requires its own `allow_websocket` setting and handshake. Neither `websocket` nor `h2c` is a valid generic token. Admission, static and h2c targets cannot use this setting.

For admission targets, each origin lane allows up to 15 WebSocket jobs, counting queued upgrades and active tunnels together. This cap limits WebSocket occupancy. It does not reserve any of the 16 private connections for ordinary requests, which may still have to wait. Tunnels cannot borrow shared connections. The limit does not apply to direct TCP upgrades.

For WebSockets, Sluice checks the upstream `101` against the client key before streaming bytes in both directions. It allocates a 16 KiB staging buffer only for a live upgrade or tunnel. Frames can exceed that size. Sluice relays ordinary upstream rejections, returns `502` for an unreachable origin or invalid handshake response, and returns `504` if the handshake expires before a response starts.

For sequential HTTP/1.1 requests through the queue, send `Connection: keep-alive`. Sluice can reuse the downstream TLS connection after a complete request and a fully flushed, explicitly framed response. It closes on conflicting close tokens, incomplete messages, upgrades outside the tunnel path, ambiguous framing, or an h2c upstream whose trailers may follow the body. Send the next request after reading the entire previous response. Pipelining is unsupported. Each request looks up the current route, even on a reused connection.

Run `python3 tests/ingress_capacity.py zig-out/bin/sluice-server --switches 1000` for 32-client warm, cold and route replacement trials. The fixture checks response identity and TLS connection counts across publications.

For a Linux loopback comparison, run `python3 tests/scheduler_profile.py old-server new-server --rounds 2` with matching profiles. Use `python3 tests/scheduler_profile.py new-server --scale 512` with a 512-client build to exercise persistent connections. The separate `python3 tests/scheduler_credits.py` simulation compares static, shared and deferred allocation under identical arrivals. Only shared allocation runs in the server.

`--io-timeout-ms` defaults to 5000. Passing zero restores that default. By default, connects get at most one second, streaming progress refreshes the I/O deadline, and unused pooled sockets expire after five seconds. HTTP/2 requests routed to `upstream_h2c` can start at headers and exchange messages before the upload finishes.

Before a client acknowledges HTTP/2 SETTINGS, it can send up to 65,535 bytes across its streams. A streaming pump reserves one early receive window when the first request on a connection leaves its body open before acknowledgment. Requests ending at headers and uploads started after acknowledgment need no reservation. Each of up to eight reservations adds seven 8 KiB pages to the existing stream buffers, for at most 448 KiB of extra payload storage per pump.

Once SETTINGS is acknowledged and the extra pages have drained, the reservation is available to another connection. A disconnect releases it immediately. A connection holding a reservation has at most five seconds from the first reservation to acknowledge SETTINGS. Shorter idle or request limits still apply. When the pool is full the pump increments `h2_early_rejections` and returns `REFUSED_STREAM` for the unprocessed upload. The client can retry after acknowledging SETTINGS. Other streams on the same connection continue normally.

Each managed proxy binding can override these limits with integer milliseconds. Omitted fields keep the existing behavior. Static routes reject timeout settings and streaming admission.

| Field | Range in ms | What it limits |
| --- | --- | --- |
| `connect_timeout_ms` | 50–60,000 | Opening a new connection to the origin |
| `queue_timeout_ms` | 1,000–300,000 | Time from admission until first dispatch to an upstream slot. When supplied, the idle timer starts at dispatch. A retry cannot renew the queue budget. |
| `idle_timeout_ms` | 1,000–3,600,000 | Inactivity, including the initial wait when `queue_timeout_ms` is omitted. Progress such as partial response headers refreshes this timer. |
| `timeout_ms` | 1,000–300,000 | Total time from admission through the upstream response, including queueing, connecting and streaming. Progress never extends this deadline. |

The earliest applicable deadline wins. Before the response starts, an expired request receives 504. After headers, the server ends the stream. A successful TCP WebSocket upgrade uses the configured `idle_timeout_ms` or a 60-second tunnel idle timeout by default.

The synchronous proxy relay has been removed. Remove `--disable-origin-queue` from launch scripts and leave `Config.disable_origin_queue` false when embedding. Opting out fails startup with `OriginQueueRequired`. Clients can receive headers before the response body finishes. A timeout after that point ends the stream. For close-delimited HTTP/1 responses, check for a clean TLS shutdown to distinguish completion from interruption.

Run `python3 tests/origin_queues.py zig-out/bin/sluice-server --http2` with Python's `h2` package for scheduling, route replacement, cancellation and duplex coverage. This fixture sets a 1500 ms timeout.

### Request headers with underscores

Proxy routes forward request headers with underscores in their names by
default. If an origin treats `X_User` and `X-User` as the same field, set
`"drop_underscore_headers": true` on that route. Sluice omits `X_User`
before forwarding the request and preserves `X-User: a_b`. The option
leaves response headers and other routes unchanged. Embedded callers can
set `ProxyRoute.drop_underscore_headers`. Static routes reject `true`.

### IPv4 and IPv6 proxying

Use `--https-bind ::1 --port 8443 --upstream [::1]:9000` for an IPv6 loopback frontend and origin. The default HTTPS bind remains `127.0.0.1`. Use one numeric address per listener. An explicit HTTPS bind cannot be combined with an inherited HTTPS listener, HTTP/3 or STUN. Inherited IPv6 HTTPS sockets also work without a bind flag.

Use bare addresses in separate JSON fields, such as `"upstream_host":"::1","upstream_port":9000`. Brackets are required for IPv6 in a combined `--upstream` argument. Scoped addresses and DNS names are rejected. `localhost` selects `127.0.0.1`. With `preserve_host: false`, the outgoing Host for that IPv6 example is `[::1]:9000`. IPv4 and IPv6 origins on the same port have distinct connection pools.

Before publishing an IPv6 origin, verify that every rollback binary can load the entire route document. An older IPv4-only process rejects the whole table. Keep a compatible seed and a working IPv4 destination for rollback, or retain an IPv6-capable binary for recovery.

Run `python3 tests/h2_abuse.py zig-out/bin/sluice-server` to replay known HTTP/2 denial-of-service patterns; `--h2spec PATH` adds the h2spec conformance suite.

Run `python3 tests/ipv6_proxy.py zig-out/bin/sluice-server` on Linux with IPv6 loopback, OpenSSL and Python h2.

### Preview and publish HTTP proxy routes

The shipped service keeps public health probes available on `/healthz` and `/readyz`. Sluice-owned `/admin/*` and `/metrics` return 403 until an operator token is configured. With a configured token, a missing or invalid bearer credential returns 401. This applies to HTTP/1.1, HTTP/2, and HTTP/3. Sluice serves `/metrics` locally, including requests with a query string, and keeps its operator bearer out of forwarded requests. Browser clients using the configured CORS origin can preflight an authenticated request. `--cors-origin` takes one exact origin or `*` in printable ASCII without spaces, at most 384 bytes in builds with HTTP/2 and 7680 bytes in HTTP/1-only TLS builds. The HTTP/1 limit reserves 1024 bytes of the request head for the request line, field framing and other preflight fields when the origin also appears in the Referer. The HTTP/2 configuration limit stays at 384 bytes so existing deployments keep the same configuration contract. Startup rejects a missing, empty, or oversized value. The managed route publication API remains on the TCP listener. HTTP/3 uses the same configured client CA and server certificate chain as TCP when `--mtls-dir` or `--mtls-provisioned-dir` is enabled.

### HTTP/1 and HTTP/2 request storage

Both paths accept up to 64 fields and a 16 KiB normalized request head, including the target and framing. HTTP/2 also accounts for decoded field names, values and 32 bytes of overhead per field, including pseudo-fields. A field section over policy receives 431 where a response is possible. Overlong targets receive 414. Split HTTP/2 Cookie fields are joined in order with a semicolon and a space. Separate Set-Cookie response fields stay separate.

A pump stores HTTP/2 heads inline. When an upload cannot fit its head alongside the 9 KiB receive window, the stream can borrow one of up to 32 fixed blocks per pump. Exhaustion refuses the affected stream with `REFUSED_STREAM`. Other streams can still dispatch. The bounded upstream request storage also has to accommodate any generated forwarding fields and buffered body.

Embedded handlers can borrow `pump.requestView(event)` during dispatch or synchronous enqueue. Keep the event across turns and borrow again before reading the body. The view expires when storage is reused, the body is consumed or aborted, or the request closes. The compatibility API `requestBytes` requires a mutable pump because it renders HTTP/2 into HTTP/1 bytes on first use. Borrow a fresh view after calling it.


Use `--admin-token-file PATH` to load an operator token from a protected file at startup. Use 1–488 visible ASCII bytes without spaces. A final newline is accepted. Bare `--admin-token` process arguments are rejected so credentials do not appear in process listings. The packaged systemd service can read the token from its credential directory with this optional drop-in.

```ini
[Service]
LoadCredential=admin-token:/etc/sluice/admin.token
ExecStart=
ExecStart=/usr/local/bin/sluice-server --config /etc/sluice/sluice.json --cert-dir /var/lib/sluice/certs --admin-token-file %d/admin-token
```

Start the TLS server with `--routes-file routes.json --admin-token-file /path/to/admin.token` to enable versioned HTTP routing. Each binding has a host, an IPv4, bare IPv6 or `localhost` upstream, a port, and an optional path prefix (default `/`). The optional `strip_prefix` and `preserve_host` fields control forwarding. To serve files instead, configure `--static-root` and set `static_dir` to a directory relative to that root. A static binding can enable `spa_fallback` for client-side routing.

```json
{"routes":[{"host":"*.example.test","upstream_host":"127.0.0.1","upstream_port":9001,"connect_timeout_ms":500,"idle_timeout_ms":3000,"timeout_ms":15000}]}
```

On Linux, add `--admission-dir /run/providers` to let a trusted local provider supply connected streams. Restrict write access to that directory to the provider. An admission binding preserves the original Host and uses a 16-byte opaque target encoded as 32 lowercase hex digits. Omit TCP and static destination fields. The origin queue must be enabled.

```json
{"routes":[{"host":"app.example.test","admission_target":"101112131415161718191a1b1c1d1e1f","connect_timeout_ms":500}]}
```

For each dial Sluice opens a Unix seqpacket exchange at `<directory>/<target>.sock`. The 40-byte UAD1 request carries four reserved zero bytes, the target, a nonzero 64-bit attempt and an absolute 64-bit monotonic deadline in nanoseconds. Integers use big-endian order. The 16-byte UAR1 response carries a one-byte status, three reserved zero bytes and the echoed attempt. Success (0) requires exactly one connected nonblocking stream via SCM_RIGHTS. Refused (1), busy (2), timeout (3) and unavailable (4) carry no descriptors. There is no TCP fallback.

The provider keeps the exchange open through idle reuse. Closing it revokes the stream. Replacing a route table retires old grants and lets assigned transfers finish. The controller can save the confirmed document and reload it on restart. Run `python3 tests/admission.py zig-out/bin/sluice-server` on Linux to exercise the complete exchange.

Compare two files offline with any build profile.

```sh
sluice-server routes diff old.json candidate.json
```

The command writes newline-delimited JSON to stdout. After the scope record, each row shows one representative request (host and path) and the upstream selected in each table. A changed `/api` row can coexist with an unchanged, more specific `/api/v1` route. A null destination means the managed proxy returns 404. An exact host owns its entire path space. For example, adding `app.example.test /api` below the wildcard moves `/api` to its new upstream and makes `app.example.test /` return 404. Equivalent tables produce only the scope record. Preview covers HTTP upstream selection on the TCP listener. It excludes reserved health, metrics, admin and ACME challenge paths, header and path rewrites, certificates, upstream health and transport behavior, including changes to timeout values alone.

Fetch the confirmed table and its generation in one request. Use the same candidate file for preview, validation and conditional apply. These examples assume curl trusts the listener's certificate.

```sh
base=https://localhost:8443/admin/routes
auth="Authorization: Bearer $SLUICE_ADMIN_TOKEN"
curl --fail --silent --show-error -H "$auth" --etag-save generation -o confirmed.json "$base"
sluice-server routes diff confirmed.json candidate.json
curl --fail -H "$auth" --data-binary @candidate.json "$base/validate"
curl --fail -H "$auth" -H "If-Match: $(cat generation)" -H "Idempotency-Key: change-42" \
  --data-binary @candidate.json "$base/apply"
```

Readback returns the exact serving document with an opaque `ETag` and the last confirmed `Idempotency-Key` when present. Validation leaves the generation intact. Apply publishes the complete table in the HTTP dispatcher. After losing an acknowledgment, read back the operation and generation or retry the same key, base tag and bytes. Idempotent replay works only for the latest publication; once a newer publication succeeds, retrying an earlier operation returns 412 (`stale_generation`). A stale tag returns 412. Reusing the current operation key with different inputs returns 409. On restart, the server reloads `--routes-file` with a fresh generation. A controller owns durable storage of its intended table.

Sluice reserves every path under `/admin/` and `/.well-known/acme-challenge/`. Managed tables reject prefixes inside those subtrees. The bare `/admin` and `/.well-known/acme-challenge` paths remain eligible for proxying. Only the exact `/healthz`, `/readyz` and `/metrics` paths are reserved, so their descendants remain eligible.

Managed tables accept up to 256 exact bindings and one one-label wildcard within 48 KiB. Inline POSTs are also subject to the listener's request-body and buffer limits. For a larger update, atomically replace the configured routes file, then send an empty POST to the same validate/apply endpoints with `Sluice-Route-File-SHA256` set to the lowercase SHA-256 of the previewed bytes. Apply still requires `If-Match` and `Idempotency-Key`. Replacing the file alone affects the next startup. Running traffic changes only after apply.

Control requests require the configured bearer token and a loopback connection. With PROXY v2, the transport peer and the reported client must both be loopback. A header without a client address cannot authorize route control. Legacy `--upstream` and `--config` proxy bindings use their existing matching rules and cannot be combined with a managed table. Run the loopback integration test with `python3 tests/managed_routes.py zig-out/bin/sluice-server` after building the TLS, H2 or full profile. With an H2-enabled build and curl compiled with HTTP/2 support, append `--http2` to check full-length authorities over the wire. A full build also accepts `--http3` in this test to check public health and the packaged admin defaults over QUIC.

On startup, `--cert-dir` reuses the active generation or an existing `fullchain.pem` and `privkey.pem` pair. An empty directory gets a self-signed localhost certificate when the filesystem supports file locking. Partial, unreadable or invalid certificate state stops startup so operators can repair it. On Linux Sluice creates its directories with mode 0700 and its keys with mode 0600. Existing directory and file permissions are preserved. An operator key may grant its service group read access. Executable keys, group-writable keys and keys accessible to other users are rejected. An interrupted first publication retries under the same lock using a fresh generation. Install legacy PEM files before starting the service, or hold its `.save.lock` during provisioning.

### Replacing a live HTTPS process on Linux

Keep one listening TCP socket open in the supervisor. Pass a duplicate as fd 3 to each generation with `LISTEN_PID` set to the child's PID, `LISTEN_FDS=1` and `LISTEN_FDNAMES=https`. Give each process its own private `--admin-unix` path (0600), a bearer token via `--admin-token-file`, a bootstrap `--routes-file` and an explicit positive `--drain-timeout-ms`. Allow more time than this grace period before the supervisor kills the retiring process. This procedure excludes companion HTTP, QUIC and STUN listeners.

Before publishing a route with `max_body_bytes`, run each candidate and rollback binary's `sluice-server routes diff confirmed.json candidate.json` against the exact intended files. Older strict parsers reject the entire document even when the limit is zero. Upgrade serving and recovery binaries first, leaving the field absent until every target accepts and enforces it. Verify an oversized upload receives 413 on a private test instance. Keep a compatible rollback binary with the confirmed document.

Apply the same preflight to `drop_underscore_headers`. Older binaries reject
the whole document even when the field is `false`. A running process keeps
its previous table after a rejected update, but a restart with that document
fails. Leave the field absent until every serving and recovery binary passes
`routes diff` and can restart from the exact candidate document. On a private
instance with filtering enabled, verify that the origin receives `X-User: a_b`
and never receives `X_User`. Retain a tested binary with the confirmed document.

If bootstrap or replay fails, leave A serving and replace B with a compatible build. Never strip a body limit or disable header filtering to make rollback succeed. If A is unavailable, keep the affected routes offline until a compatible build can enforce the confirmed policy.

1. Leave A serving. Start B with `--start-paused`. B handles private admin calls while its health endpoint returns 503 and it accepts no public connections.
2. Serialize writes. Apply the intended routes to B through `/admin/routes/apply` with B's ETag and an idempotency key, even for an identical seed. PUT each PEM bundle to `/admin/sni/<host>` from the application's certificate source. Replay **all** revocations before activation. Start `POST /admin/cluster/revoke-sync/:version/:serial` at version 1 and replay in order. Direct additions through `POST /admin/revocations/add` do not advance that version. Reapply those serials separately or include them in the authoritative stream. If you cannot account for every revocation, keep A serving and B paused. Repeat the full replay after a cold restart.
3. Authenticate `GET /admin/handover` on B. Check that it is paused, has applied routes and is not draining. Compare `GET /admin/routes` and the intended hostnames with the desired state. Send `POST /admin/activate` with B's own route and SNI generations, for example `{"routes_generation":"0123456789abcdef0123456789abcdef","sni_generation":7,"min_sni_hosts":2}`. Both calls require a bearer token.
4. If preparation fails, discard B and keep A serving. If the activation reply is lost, read B's state again. Confirm B is active, healthy and serving the intended configuration before switching the admin target and draining A via `POST /admin/drain`. If B fails verification, drain B and keep A. Resume writes on the active process. The retiring process releases its listener and gives accepted work, including WebSockets, up to the drain deadline to finish.

**Optional activation checks.** Add either or both fields to the activation request. Omitting a field skips its check.

- `identity_sha256` takes 64 lowercase hex characters. It covers the default TLS identity, sorted hostname mappings, public certificate chains, unknown-host policy and supported client authentication and trust settings. Private keys and session secrets are excluded. Handover readback reports `null` when measurement is unavailable.
- `revocation_version` takes an unsigned 64-bit JSON integer. Readback starts at zero and counts only `revoke-sync` deltas, not direct `/admin/revocations/add` serials. A matching version alone cannot establish the contents, completeness, or freshness of the revocation list. Require authoritative complete replay (including direct `/admin/revocations/add` entries) before activating, and keep A serving with B paused if the source is incomplete.

Use expectations from an independently verified identical incumbent or from the desired configuration. Echoing B's own values only checks for changes since readback. For a planned rotation, pin the new identity. An ephemeral default certificate changes across restarts.

For urgent revocations, update every serving generation in place or isolate stale generations immediately. Draining stops new accepts. Existing sessions can continue until the drain deadline.

A malformed request, including explicit `null`, returns 400. An incomplete publication, missing required identity measurement or mismatched precondition returns 412 and leaves B paused. A repeated activation returns 409. A draining candidate cannot activate.

Run `python3 tests/ingress_handover.py zig-out/bin/sluice-server` with an H2-enabled build, Python h2 and OpenSSL. Add `--reuseport` to observe the independent-socket control. Separate listening sockets can queue clients on a paused candidate.

### Embedding one or more servers

`sluice.ingress.run(allocator, io, config)` runs the default server. It needs TLS,
so build sluice with `.profile = .tls`, `.h2` or `.full`. Call
`sluice.ingress.beginDrain()` to shut it down. An overlapping default run
returns `error.AlreadyRunning`. The CLI uses this same single pump.

For independently managed listeners in one process, allocate one
`sluice.ingress.Server` per server. Each owns its pump, route table, response
buffers, metrics, admin and HTTP companion peers. Keep the address stable
until `run` returns. A full Linux x86-64 Debug build uses about 20.55 MiB
of fixed storage per server. Check `@sizeOf(sluice.ingress.Server)` for
your target. Optional origin queues and exporters allocate separately.

```zig
const server = try allocator.create(sluice.ingress.Server);
defer allocator.destroy(server);
server.init();
try server.run(allocator, io, .{
    .port = 0,
    .bound_port = &bound_port,
    .stop_requested = &stop,
});
```

Run each server on its own thread. Give each one a separate
`std.atomic.Value(u16)` initialized to zero for `bound_port` and a
`std.atomic.Value(bool)` initialized to false for `stop`. The port is
published after startup. From another thread, call `server.beginDrain()`
while the server is running. Set `stop` to true if shutdown can be requested
before the server enters `run`. Reuse the
server after `run` returns, with fresh readiness and stop flags. Calling
`run` twice concurrently on the same server returns `error.AlreadyRunning`.

Only the default server installs process signal handlers and reads
`LISTEN_FDS`. Explicit servers ignore `install_signal_handlers` and
`use_inherited_listen_fd`. On POSIX, pass each server a distinct
`inherited_fds` set to adopt sockets. An overlapping run or an invalid
descriptor set leaves the descriptors with the caller. A valid set
transfers to the server as soon as the run is admitted, including when
later configuration checks fail. Give each server its own mutable files, such as its
managed routes and certificate directory. See the
[two-server test](packages/ingress/instance_test.zig) for a complete example.

#### Embedded paused-startup lifecycle

On POSIX TLS builds (`-Dprofile=tls`, `h2` or `full`), embedders can replace a
live `sluice.ingress.Server` on a shared supervisor-owned listening socket
without an admin listener or bearer token by setting `Config.startup_lifecycle`
(`sluice.ingress.lifecycle.StartupHook`). This requires `start_paused = true`,
`routes_path != null` (a bootstrap managed routes file) and a single inherited
listening TCP socket named `"https"` in `Config.inherited_fds`. It forbids
`admin_unix`, `admin_listen`, `admin_token`, `admin_token_path`, `http_listen`,
`h3_max != 0` and `stun_max != 0` (`error.InvalidPausedConfiguration`), and the
public listener isolates `/admin/*` as `404`. Existing guards still apply
(`drain_timeout_ms` must be positive when set. `unknown_sni = .reject` returns
`error.UnsupportedUnknownSniBootstrap`).

The hook runs once on the dispatch thread before the event loop starts. Use the
borrowed `*Candidate` only during the callback. Read, validate and publish routes,
install SNI certificates, replay revocations and call `activate` once. Each failed
mutation leaves the previous state intact. Retrying the same route operation is
idempotent only while it is the latest publication. After a later update, use
`readRoutes` to reconcile a lost reply.

`Status.preconditions` requires a route generation and a measurable TLS identity.
Replace the candidate's observed values with trusted expectations before activation.
Include any directly added serials in the authoritative revocation history. Return
an error if the history is incomplete. Returning without activation raises
`error.StartupNotActivated`. If the hook fails, even after calling `activate`,
startup aborts before accepting connections.

This hook is for startup only. For live, in-place revocation, use the managed
admin listener. With embedded startup, replace and isolate stale instances when
an urgent revocation arrives. Draining alone leaves held connections open.

```zig
const lifecycle = sluice.ingress.lifecycle;

const CandidatePlan = struct {
    routes_doc: []const u8,
    sni_host: []const u8,
    cert_pem: []const u8,
    key_pem: []const u8,
    revocations: []const lifecycle.RevocationDelta,
    // Independently trusted expectations (from an identical known-good incumbent
    // or independently provisioned desired TLS config and revocation history).
    expected_identity_sha256: [32]u8,
    expected_revocation_version: u64,

    fn onStart(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
        var read_buf: [lifecycle.route_document_bytes_max]u8 = undefined;
        const initial = try cand.readRoutes(&read_buf);
        _ = try cand.applyRoutes(initial.generation, "handover-boot", .{ .document = self.routes_doc });
        _ = try cand.installSniPem(self.sni_host, self.cert_pem, self.key_pem);
        _ = try cand.replayRevocations(self.revocations);

        const rb = try cand.readRoutes(&read_buf);
        if (!std.mem.eql(u8, rb.document, self.routes_doc)) return error.RouteReadbackMismatch;
        if (!cand.hasSniHost(self.sni_host)) return error.MissingSniHost;

        var expected = try cand.snapshot().preconditions(1);
        expected.identity_sha256 = self.expected_identity_sha256;
        expected.revocation_version = self.expected_revocation_version;
        _ = try cand.activate(expected);
    }
};

// On the candidate's thread, adopt a dup of the supervisor-owned TCP listener:
const dup_fd = try sluice.core_io.listen_fds.dupFdPosix(@intCast(supervisor_listener.handle()));
const inherited = try sluice.core_io.listen_fds.ActivationSet.fromSlice(&.{
    .{ .fd = dup_fd, .name = "https" },
});
try candidate.run(allocator, io, .{
    .start_paused = true,
    .drain_timeout_ms = 5_000,
    .routes_path = bootstrap_routes_path,
    .cert_dir = provisioned_default_cert_dir,
    .unknown_sni = .reject_uncovered,
    .inherited_fds = inherited,
    .bound_port = &candidate_port,
    .stop_requested = &candidate_stop,
    .startup_lifecycle = lifecycle.StartupHook.bind(CandidatePlan, &plan, CandidatePlan.onStart),
});
```

Wait for a nonzero `candidate_port` or a startup error. A port signals startup,
not continued health. Confirm the replacement is still running and ready, and
serialize cancellation with cutover before calling `incumbent.beginDrain()`. If
startup or activation fails, the incumbent stays active and queued clients on
the shared socket remain untouched. To roll back before draining the incumbent,
drain the candidate with `candidate.beginDrain()` (or set `candidate_stop`
before `run` starts) and keep the incumbent serving. After the incumbent has
exited, roll back by starting a fresh paused candidate from the application's
own confirmed routes, certificates and revocation log. See the
[embedded lifecycle tests](packages/ingress/lifecycle_test.zig) for complete
examples.

### Zero-Downtime Restart & Socket Handover (`LISTEN_FDS` / `LISTEN_FDNAMES`)

On POSIX targets, `sluice-server` (and `ingress.run`) adopts all pre-bound listening sockets passed by `systemd` or a custom process supervisor via `LISTEN_PID`, `LISTEN_FDS`, and `LISTEN_FDNAMES` (`sd_listen_fds_with_names` convention), sets `FD_CLOEXEC` on adopted descriptors, and closes any unadopted descriptors before entering the event loop.

| `LISTEN_FDNAMES` token (case-insensitive) | Adopted listener | Notes |
| --- | --- | --- |
| `https`, `tls`, `public`, `sluice-https`, `sluice-tls` | Primary HTTPS (H1 / H2) TCP listener | Falls back to the first unnamed TCP descriptor when `LISTEN_FDNAMES` is absent. |
| `http`, `companion`, `redirect`, `sluice-http` | Companion plain-HTTP (`:80`) ACME HTTP-01 & `308` redirect listener | Uses the inherited bound port and redirects to the active HTTPS port (or `--http-redirect-port`). |
| `admin`, `control`, `sluice-admin` | Isolated HTTP/1.1 admin listener (`AF_UNIX` stream or loopback TCP) | Non-loopback TCP descriptors are rejected fail-closed (`AdminListenMustBeLoopback`). |
| `quic`, `h3`, `udp`, `sluice-quic`, `sluice-h3` | QUIC / HTTP/3 UDP listener | Falls back to the first unnamed UDP descriptor when `LISTEN_FDNAMES` is absent. |

**Socket activation for static configurations**

For managed routes and runtime SNI, follow [Replacing a live HTTPS process on Linux](#replacing-a-live-https-process-on-linux) instead. Activate B before draining A.

1. The supervisor owns the listening sockets (for example via `systemd` `.socket` units with `FileDescriptorName=` or a parent process that `dup()`s its bound sockets across generations).
2. To replace a running worker without dropping traffic, the supervisor signals the old process to drain (`SIGTERM` or `POST /admin/drain` on the isolated admin socket). The old process immediately closes its copies of the listening sockets (stopping `accept()` on HTTPS, companion HTTP, and isolated admin) while continuing to serve and flush in-flight requests until active peers finish or the drain deadline expires.
3. Because the supervisor still holds the kernel listening sockets open, incoming TCP handshakes and queued requests remain in the kernel accept queue with zero `ECONNREFUSED` window.
4. The supervisor starts the new `sluice-server` process with `LISTEN_PID`, `LISTEN_FDS`, and `LISTEN_FDNAMES` pointing to the same sockets; the new process adopts all roles and immediately drains the queued connections.

Use `sluice` as a Zig library (`@import("sluice")`) in a downstream project: see [`examples/hello-server/`](examples/hello-server/) for a complete standalone `build.zig.zon` consumer (it builds the `core` profile unless given `-Dprofile`), [`examples/stream-upload/`](#streaming-request-bodies) for streaming request bodies, [`examples/core-https/`](examples/core-https/) for an HTTPS client on the zero-C-dependency `core` profile using the Zig standard-library TLS client, and [`examples/systemd/`](examples/systemd/) for unprivileged `systemd` socket activation (`sluice.socket` + `sluice.service`).

### Application listener capacity

`PumpServer` takes a compile-time limit of 1 to 1,024 simultaneous accepted
connections on a single nonblocking pump. The pump reserves storage up front,
including two event slots per connection, so higher capacities use more memory.
Leave file descriptor headroom for the listener and other open files. The
kernel's listen backlog for pending connections is separate.

```zig
const Pump = sluice.PumpServer(1024);
try Pump.serveHttp(io, App, &app, null, .{});
```

Use `Pump.serveTls` for TLS, which needs `.profile = .tls`, `.h2` or `.full`. If you pass a bound listener to `Pump.serveHttpListener`
or `Pump.serveTlsListener`, you retain ownership and must close it after serving.
The `serveHttpPump` and `serveTlsPump` helpers and their listener variants default
to 32 connections and 64 event slots.

On Linux, run `zig build listener-capacity-test -Dprofile=core -j2 --summary all`
to verify the 1,024-connection limit.

### HTTP/1.1 keep-alive

Pump listeners (`serveHttpPump`, `serveTlsPump` and their listener variants) and
`BlockingBridge` serve sequential HTTP/1 requests on one connection. HTTP/1.1
connections stay open unless the client sends `Connection: close`. HTTP/1.0
connections stay open only with `Connection: keep-alive`. A connection closes
after `read_timeout_ms` without a request, after a refused or partly read
request, and while draining. When every slot is taken, a new client replaces the
connection that has been idle longest. Set `ServeConfig.keep_alive = false` or
`BridgeConfig.keep_alive = false` to close after each response. `serveHttp1` and
`serveTls` always close.

A bridge handler controls its own response bytes. `RequestView.formatResponse`
keeps the connection open when the client allows it. `formatWireResponse` still
writes `Connection: close`.

### Streaming through `BlockingBridge`

A route classified as `.stream` runs on a bridge worker and reads the request
body and writes the response in pieces, with blocking calls. Each exchange uses
only the buffers of its slot, so a 64 MiB upload takes no more memory than a
small one.

```zig
fn copy(_: ?*anyopaque, exchange: *sluice.blocking_bridge.StreamExchange) anyerror!void {
    var buf: [16 * 1024]u8 = undefined;
    var total: u64 = 0;
    while (true) {
        const n = try exchange.read(&buf); // 0 at the end of the body
        if (n == 0) break;
        total += n; // write buf[0..n] to storage here
    }
    var text: [32]u8 = undefined;
    const body = try std.fmt.bufPrint(&text, "{d}\n", .{total});
    try exchange.respond(.{ .status = 201, .content_length = body.len });
    try exchange.write(body);
}

bridge.initInPlace(cfg, classifyRoute, handleInline, handleBlockingWork, null);
bridge.setStreamHandler(copy);
```

Leave `StreamResponse.content_length` null to send the response chunked.
`BridgeConfig.max_stream_body_bytes` (64 MiB) caps the request body and
`stream_timeout_ns` (10 minutes) bounds the exchange. A handler error before
`respond` becomes an error status. After `respond` it closes the connection, so
the client sees a truncated response. To make that certain, the last byte of a
response with a `content_length` is sent only after the handler returns.

For multipart uploads, feed the pieces to `sluice.multipart.Reader`. It accepts
input split at any byte and returns part headers and data without buffering the
parts. For a custom transport, `sluice.encodeHttp1ResponseHead` writes a
response head with explicit framing and `Connection`, and refuses headers that
contain CR, LF or other control characters.

### Streaming request bodies

Use `sluice.streamRoute` to check, forward or reject a body as bytes arrive,
even when it exceeds the buffered limit. Streaming requires a pump listener.
Use `sluice.serveHttpPump` for plain HTTP or `sluice.serveTlsPump` for TLS.
For a bound socket, use `sluice.serveHttpPumpListener` or `sluice.serveTlsPumpListener`.
Ordinary `.handler` routes still receive the complete body in `ctx.body`.

In the [complete example](examples/stream-upload/main.zig), these entries in
`ServerConfig.routes` pair a streamed upload with a buffered checksum.
`max_upload_bytes` is 1 MiB and `openUpload` accepts or rejects the request
based on its head.

```zig
sluice.streamRoute(.{ .method = .PUT, .path = "/uploads/:name", .max_body_bytes = max_upload_bytes, .open = openUpload }),
.{ .method = .POST, .path = "/checksum", .handler = checksum },
```

`PUT /uploads/:name` counts each body and computes its
CRC-32 in one of four fixed slots, then discards the bytes. Nothing is stored.
`POST /checksum` is an ordinary buffered route. `GET /uploads` lists the bytes
each open upload has received so far, so you can watch a stalled client.

```sh
cd examples/stream-upload
zig build -j2
./zig-out/bin/stream-upload --port 8080   # add --tls for HTTP/2 with an ephemeral certificate
```

In a second terminal, from the same directory:

```sh
head -c 1048576 /dev/urandom > big.bin   # the example accepts up to 1 MiB per body
curl -T big.bin http://127.0.0.1:8080/uploads/big.bin
curl http://127.0.0.1:8080/uploads
```

- `StreamRoute.max_body_bytes` caps one streamed body. A larger declared
  `Content-Length` gets 413 before `open` runs. A chunked or HTTP/2 body that
  grows past the cap gets 413 and `abort(.too_large)`. Buffered routes also
  obey `ServeConfig.max_body_bytes`. On pump listeners, the HTTP/1.1 request
  head and body must fit together in 16 KiB. HTTP/2 buffers at most 8 KiB of
  body per stream. Use a stream route for larger bodies.
- `ServerConfig.max_active_uploads` caps the stream bodies open at once. The
  application driver returns 503 when no upload slot is free. Connections,
  HTTP/2 streams and free poller slots can further limit concurrency.
  HTTP/2 requests with large headers and a body may need a shared buffer.
  When a listener with stream routes allows more HTTP/2 streams than
  shared buffers, it reserves one buffer for buffered requests. This applies
  even when all configured routes stream.
  If no shared buffer is available to a stream that needs one, HTTP/2 sends
  `REFUSED_STREAM` before the application opens the upload. Uploads that fit
  inline can still use all configured upload slots. Neither limit changes
  `PumpServer` connection capacity.
- `open` runs as soon as the request head arrives, whether or not the client
  sent `Expect: 100-continue`. Its parameters, headers and scratch buffer end
  when it returns, so copy what the sink needs. A server with stream routes
  cannot set `pre_route`, because that hook may read bodies. Put such checks
  in `open` and in each handler.
- `reserve` answers synchronously and lends a buffer to the driver, which
  passes it back once through `return_grant` in the same turn with the number
  of bytes written, 0 included. The driver writes at most the requested size,
  even into a larger buffer, and keeps no reference after the return.
- `finish` runs once after the whole body. `done` means the sink has released
  its state. It is final, so a response that cannot be delivered or a
  connection closed afterwards does not undo what the sink has published.
  Every other ending is followed by exactly one `abort` with the reason,
  including client disconnects, malformed bodies, the cap, timeouts, draining
  and a `failed` result from the sink.
- A response from `open` or the sink is encoded synchronously, so its headers
  and body must stay valid until the next call into the sink. The example
  formats its receipt in the slot it has just freed. This is safe because the
  driver encodes the response before another upload can claim that slot.
- A sink that cannot take bytes yet returns `.wait`. `until_ns` is an absolute
  `std.Io.Clock.awake` time. `readable` and `writable` name a handle that the
  sink owns and keeps open until the driver calls it again or aborts it. The
  driver may poll it many times before then. `finish` may return `.wait` only
  when `poll_finish` is set.
- Pump listeners default to a 30 s total request deadline, including time
  spent waiting on the sink. Raising `max_body_bytes` leaves that deadline
  unchanged. Allow time for the largest body at the slowest rate you support
  plus sink delays. For five minutes, set `.total_read_timeout_ms = 300_000`
  in `ServeConfig` (under `.serve` for TLS). Setting it to `0` disables the
  deadline, so slow uploads can occupy slots for longer.
  `read_timeout_ms` still limits idle time while waiting for client bytes.
- During shutdown, admitted uploads and partially received buffered HTTP/1.1
  requests can finish within `drain_grace_ms`. The listener closes idle
  connections and refuses new uploads, including ones with empty bodies.
  On a listener with stream routes, reaching `max_requests` stops all new
  handler calls, even for partially received requests.
- Use `.empty` or `.slice` response bodies. A `.stream` body is released and,
  like `.file_region`, replaced with 500. So is a slice over 4 KiB on HTTP/2,
  or over 8 KiB on HTTP/1.1, or one whose encoded head and body exceed 12 KiB,
  because the driver copies the response before the sink may free its storage.

On Linux, `python3 tests/stream_upload.py examples/stream-upload/zig-out/bin/stream-upload`
checks the example over loopback, with Python h2 4.3.0 installed. It covers
HTTP/1.1 over TCP and TLS, and multiplexed HTTP/2 over TLS.

## Third-party notices

A `core` build contains only Zig code. The `tls`, `h2` and `full` profiles also link AWS-LC, and `full` adds ngtcp2, nghttp3 and sfparse. Binaries that link C code should ship its license texts. [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) says which profile links what and points at each text.
