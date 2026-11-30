# sluice

A modular networking and web server library for Zig.

Instead of bolting a separate reverse proxy in front of your app, pulling in C libraries you do not use, or fighting flaky socket tests, `sluice` lets you pick the exact transport tier you need and run the same server code in memory or on live sockets.

- **Pay Only for What You Use:** C dependencies are lazy and optional (included by default in `full`). Pick the `core` profile for plain TCP, UDP, HTTP/1.1, WebSocket, and SSE with zero C code and zero libc.
- **Built-In TLS 1.3 Without a Sidecar:** Terminate TLS 1.3, HTTP/2, HTTP/3, and ACME certificate renewals directly in your binary, including zero-downtime certificate reloads.
- **Deterministic Network Testing:** Replay packet loss, latency, slowloris peers, and full TLS/HTTP exchanges in memory with `SimNet` before touching a real socket.
- **Library or Standalone Proxy:** Embed `sluice` in your Zig app or run `sluice-server` straight in front of an existing upstream service.

## Transport Profiles

Pick a profile in `build.zig` or on the CLI with `-Dprofile` (or toggle `-Dtls`, `-Dh2`, and `-Dquic` individually):

| Profile | C Dependencies | Includes |
| --- | --- | --- |
| `core` | None | TCP, UDP, HTTP/1.1, `ws://`, SSE, streaming |
| `tls` | AWS-LC | `core` + TLS 1.3, `wss://`, cert hot-swap |
| `h2` | AWS-LC, `nghttp2` | `tls` + HTTP/2 over ALPN |
| `full` *(default)* | AWS-LC, `nghttp2`, `ngtcp2`, `nghttp3` | `h2` + QUIC / HTTP/3 |

```zig
const sluice_dep = b.dependency("sluice", .{
    .target = target,
    .optimize = optimize,
    .profile = .core, // .core | .tls | .h2 | .full
});
exe.root_module.addImport("sluice", sluice_dep.module("sluice"));
```

## Quick Start

Status: `v0.2.0` (active development). Requires **Zig 0.17.1+**.

```zig
const std = @import("std");
const sluice = @import("sluice");

fn hello(ctx: *const sluice.RequestContext) sluice.Response {
    const name = ctx.param("name") orelse "world";
    const body = std.fmt.bufPrint(ctx.scratch, "hello, {s}\n", .{name}) catch name;
    return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = body } };
}

const App = sluice.Server(.{
    .routes = &.{
        .{ .method = .GET, .path = "/hello/:name", .handler = hello },
    },
});

pub fn main(init: std.process.Init) !void {
    var app: App = .{};
    // With .profile = .h2 or .full, swap to sluice.serveTlsPump for TLS 1.3 + HTTP/2
    try sluice.serveHttpPump(init.io, App, &app, null, .{
        .bind_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8080 },
    });
}
```

Full consumer example: [`examples/hello-server/`](examples/hello-server/).

```bash
# Test any transport profile
zig build test -Dprofile=core
zig build test -Dprofile=tls
zig build test -Dprofile=full

# Build CLI binaries (sluice-server, sluice-client, sluice-load, sluice-audit)
zig build -Doptimize=ReleaseFast

# Run the network simulator demo
zig build run
```

## Packages

| Package | What it does |
| --- | --- |
| `sluice` | Umbrella module and top-level aliases |
| `core-io` | TCP/UDP pumps, timers, `SimNet` simulator, `PROXY` v2 |
| `http-wire` | HTTP/1.1 parser, multipart, HTTP/2 & HTTP/3 bindings |
| `http-server` | Router, `StreamPump`, `HttpPump`, `TlsPump`, server runners |
| `http-middleware` | Static files, compression, CORS, CSRF, rate limiting |
| `tls` | Cert store, revocation, external signer hook |
| `pki` | X.509 certificate generation, PEM codec, mTLS |
| `acme` | ACME v2 certificate issuance and renewal |
| `client` | Outbound HTTP/TCP/UDP client, pooling, SSRF guard |
| `realtime` | WebSocket frames, SSE, WHIP/WHEP |
| `webrtc` | STUN responder and TURN credentials |
| `telemetry` | Trace context, histograms, Prometheus, OTLP |
| `cluster` | ACME leases, session ticket rotation, revocation sync |

## Reverse Proxy

```bash
# TLS 1.3 proxy in front of localhost:3000
./zig-out/bin/sluice-server --port 8443 --upstream 127.0.0.1:3000

# Config file + ACME certs
./zig-out/bin/sluice-server --config deploy/sluice.example.json --cert-dir /var/lib/sluice/certs
```

`systemd` unit files are in [`deploy/`](deploy/).

## License

[MIT](LICENSE)
