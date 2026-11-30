# sluice

Composable, single-binary Zig 0.17+ networking and application server stack.

`sluice` terminates TLS 1.3 directly in-process (no required external reverse proxy), compiles a unified AWS-LC + `nghttp2` + `ngtcp2` + `nghttp3` C protocol core via `build.zig` against one shared `libcrypto`/`libssl`, and structures every capability as an independent, zero-allocation-hot-path Zig package.

## Packages (12 Composable Modules)

| Package | Responsibility |
| --- | --- |
| `packages/core-io` | Cross-platform `std.Io.net` TCP/UDP driver (`TCP_NODELAY`, `LISTEN_FDS` inherited socket adoption), batched sans-IO contract, fixed-capacity `TimerWheel`, deterministic `SimNet`, `PROXY` v2 binary parser, GSO coalescing planner, and QUIC-LB CID + `SO_REUSEPORT_ATTACH_BPF` steering (`/admin/io/offload`). |
| `packages/tls` | Runtime-swappable atomic `HostTlsPolicy`/`CertBundle`, `RevocationList`, opaque external `Signer` hook (HSM/TPM/KMS), and `secureZero` key wiping. |
| `packages/pki` | AWS-LC X.509 v3 Root CA → Intermediate CA → Server/Client Leaf builder (`BasicConstraints`, `KeyUsage`, `EKU`, `SAN`), BIO PEM export/import codec, and end-to-end mTLS 1.3 verification. |
| `packages/http-wire` | HTTP/1.1 parser, streaming `multipart/form-data` iterator (`POST /upload`), Zig 0.17 `Smith` fuzz targets, unified `nghttp2`/`ngtcp2`/`nghttp3` C core bindings, and live UDP QUIC/HTTP/3 drivers. |
| `packages/http-middleware` | Traversal-safe static path canonicalizer, `ETag`/`If-None-Match` + HTTP `Range` (`206`), `Accept-Encoding` (`zstd`/`br`/`gzip`), CORS, CSRF `Sec-Fetch-Site`, HSTS/`Alt-Svc` headers, and fixed-capacity token-bucket rate limiter. |
| `packages/http-server` | `comptime`-unrolled router (`:param` & `/*`), `BodySource`, watermark load shedding (`503`), 0-RTT mutation guard (`425`), draining `/readyz`, Admin API, and mTLS `PeerCert` authorization. |
| `packages/acme` | Sans-IO ACME v2 (RFC 8555) state machine (HTTP-01 / TLS-ALPN-01 / DNS-01), live `/.well-known/acme-challenge/:token` responder, ARI/lifetime renewal scheduling & `HostTlsPolicy` hot-swap (`/admin/acme/status`, `POST /admin/acme/renew`), and atomic write-temp + rename PEM persistence. |
| `packages/client` | Outbound HTTP/TCP/UDP client primitives: post-DNS SSRF IP filter (incl. IPv4-mapped IPv6), Happy Eyeballs v2 (RFC 8305) interleaver (`--fallback-host`, `--fallback-port`), fixed-capacity connection pool (`-n`), circuit breaker (`--circuit-breaker`), and mTLS config. |
| `packages/telemetry` | Pure-Zig W3C `traceparent` codec, drop-on-full `SpanRing`, fixed-bucket `LatencyHistogram`, Prometheus text exposition formatter, and OTLP/HTTP JSON batch serializer. |
| `packages/realtime` | RFC 6455 WebSocket `Sec-WebSocket-Accept` + bounded frame codec, multi-line SSE formatter, and WHIP/WHEP (`POST /whip` → `201 Created`) helpers. |
| `packages/webrtc` | Sans-IO WebRTC session adapter on isolated per-worker UDP media ports (`--stun-max`, `--stun-port`), live RFC 8489 STUN Binding responder, and TURN REST HMAC-SHA1 ephemeral credentials (`GET /webrtc/turn-credentials`). |
| `packages/cluster` | Multi-node coordination (`/admin/cluster/*`): single-leader ACME renewal leases, 3-slot STEK rotation ring with `secureZero`, and monotonic mTLS revocation delta sync (`/admin/cluster/revoke-sync/:version/:serial`). |

## Binaries & Quick Start (Zig 0.17.1+)

```bash
# Run all 12 package test suites (live TCP/UDP loopback, QUIC/H3, fault simulation)
zig build test --summary all

# Build all binaries (sluice-server, sluice-client, sluice-load, sim-demo)
zig build -Doptimize=ReleaseFast

# Run direct-TLS 1.3 server (keep-alive H1, persistent H2, UDP QUIC/H3, UDP STUN, WS/SSE, WHIP/TURN, Multipart, ACME, Cluster, Offload, Static, Encoding, CORS/CSRF, RateLimit, PROXY v2, LISTEN_FDS, Admin/OTLP)
./zig-out/bin/sluice-server --port 8443 --workers 8 --h3-max 10 --stun-max 100 --stun-port 10000 --static-dir ./public --cert-dir ./certs

# Load test live TLS 1.3 HTTP/1.1, HTTP/2 (persistent keep-alive), and HTTP/3 (UDP QUIC v1)
./zig-out/bin/sluice-load --host 127.0.0.1 --port 8443 --path /healthz --proto h1 --keep-alive -c 8 -n 2000 --insecure
./zig-out/bin/sluice-load --host 127.0.0.1 --port 8443 --path /api/jobs/42 --proto h2 --keep-alive -c 8 -n 2000 --insecure
./zig-out/bin/sluice-load --host 127.0.0.1 --port 8443 --path /healthz --proto h3 -c 1 -n 10 --insecure

# Hardened outbound TLS 1.3 client (SSRF guard + Happy Eyeballs v2 + CircuitBreaker + ConnectionPool + native mTLS)
./zig-out/bin/sluice-client --host 127.0.0.1 --port 8443 --path /healthz -n 5 --allow-loopback --cacert ./mtls/ca.pem --cert ./mtls/client.crt --key ./mtls/client.key

# Run ReleaseFast hot-path microbenchmarks & deterministic SimNet demo
zig build bench -Doptimize=ReleaseFast
zig build run

# Cross-compile for ARM64 Linux and macOS
zig build -Dtarget=aarch64-linux -Doptimize=ReleaseFast
zig build -Dtarget=aarch64-macos -Doptimize=ReleaseFast
```


### Quick Start: Reverse Proxy & Zig Library

Run `sluice-server` directly in front of an upstream service (one-liner or declarative JSON config):

```bash
# Instant HTTPS reverse proxy in front of localhost:3000
./zig-out/bin/sluice-server --port 8443 --upstream 127.0.0.1:3000

# Declarative host/path routing, ACME cert persistence, and systemd LISTEN_FDS
./zig-out/bin/sluice-server --config deploy/sluice.example.json --cert-dir /var/lib/sluice/certs
```

Use `sluice` as a Zig library (`@import("sluice")`) in a downstream project — see [`examples/hello-server/`](examples/hello-server/) for a complete standalone `build.zig.zon` consumer, and [`deploy/`](deploy/) for unprivileged `systemd` socket activation (`sluice.socket` + `sluice.service`).
