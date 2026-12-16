"""Exercise 32 concurrent HTTP/1.1 clients through a TLS-enabled sluice-server."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPException, HTTPResponse, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time


WIDTH = 32
HOST = "bench.example.test"
TIMEOUT = 5


class Origin(ThreadingHTTPServer):
    request_queue_size = 64

    def __init__(self, label):
        super().__init__(("127.0.0.1", 0), Handler)
        self.label = label
        self.accepts = 0
        self.release = Event()
        self.release.set()

    def get_request(self):
        pair = super().get_request()
        self.accepts += 1
        return pair

    def routes(self):
        route = dict(host=HOST, upstream_host="127.0.0.1", upstream_port=self.server_port)
        return json.dumps(dict(routes=[route])).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        self.server.release.wait(1)
        body = self.server.label + self.path.encode()
        if self.path == "/chunked":
            head = b"Transfer-Encoding: chunked"
            body = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
        elif self.path == "/eof":
            head = b"Connection: close"
            self.close_connection = True
        else:
            head = b"Content-Length: %d" % len(body)
        self.wfile.write(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n" + body)

    def log_message(self, *args):
        pass


def check_boundaries(connect, origin):
    # HTTPResponse leaves the socket in our hands. Verify actual EOF when
    # closing, and issue the next request on the very same TLS stream otherwise.
    for final_path, connection in (("/fixed", ""), ("/fixed", "keep-alive, close"),
                                   ("/eof", "keep-alive"), ("/fixed", "close")):
        with connect() as sock:
            for path, option in (("/chunked", "keep-alive"), (final_path, connection)):
                header = f"Connection: {option}\r\n" if option else ""
                sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{header}\r\n".encode())
                with HTTPResponse(sock) as response:
                    response.begin()
                    assert response.status == 200 and response.read() == origin.label + path.encode()
                    if path == "/chunked":
                        assert not response.will_close
                    else:
                        assert response.getheader("Connection", "").lower() == "close"
                        assert sock.recv(1) == b"", (path, option)


def measure(mode, batches, origins, connect, publish, workers):
    sockets = [None] * WIDTH
    errors = Counter()
    handshakes = successes = max_accepts = 0
    start = time.monotonic()
    initial = origins[0].accepts
    for batch in range(batches):
        origin = origins[batch % 2] if mode == "churn" else origins[0]
        if mode == "churn" and batch:
            publish(origin, batch)
            initial = origin.accepts
        pending = {i: workers.submit(connect) for i, sock in enumerate(sockets) if sock is None}
        for i, future in pending.items():
            try:
                sockets[i] = future.result()
                handshakes += 1
            except OSError as exc:
                errors[type(exc).__name__] += 1

        # Send the full burst before reading any replies. The short hold
        # exposes the original per-origin ceiling even on loopback.
        if batch == 0:
            origin.release.clear()
        option = "close" if mode == "cold" else "keep-alive"
        for i, sock in enumerate(sockets):
            if sock is None:
                continue
            try:
                sock.sendall((f"GET /{batch}/{i} HTTP/1.1\r\nHost: {HOST}\r\n"
                              f"Connection: {option}\r\n\r\n").encode())
            except OSError as exc:
                errors[type(exc).__name__] += 1
                sock.close()
                sockets[i] = None
        if batch == 0:
            time.sleep(.1)
            origin.release.set()

        def receive(i):
            sock = sockets[i]
            if sock is None:
                return None
            try:
                with HTTPResponse(sock) as response:
                    response.begin()
                    body = response.read()
                    if response.status != 200:
                        return f"HTTP {response.status}"
                    if body != origin.label + f"/{batch}/{i}".encode():
                        return "wrong origin or request"
                    if mode == "cold":
                        if not response.will_close or sock.recv(1) != b"":
                            return "expected close"
                    elif response.will_close:
                        return "unexpected close"
                    return "ok"
            except (OSError, HTTPException) as exc:
                return type(exc).__name__

        for i, result in enumerate(workers.map(receive, range(WIDTH))):
            if result is None:
                continue
            if result == "ok":
                successes += 1
            else:
                errors[result] += 1
            if result != "ok" or mode == "cold":
                sockets[i].close()
                sockets[i] = None
        max_accepts = max(max_accepts, origin.accepts - initial)
        if errors["TimeoutError"]:
            break
    elapsed = time.monotonic() - start
    for sock in sockets:
        if sock is not None:
            sock.close()
    total = WIDTH * batches
    attempted = successes + sum(errors.values())
    print(f"{mode}: requests={attempted}/{total} ok={successes} errors={dict(errors)} "
          f"503={errors['HTTP 503']} tls={handshakes} upstream_max_per_generation={max_accepts} "
          f"elapsed={elapsed:.3f}s requests/s={attempted / elapsed:.1f}", flush=True)
    return successes == total and handshakes == (total if mode == "cold" else WIDTH) and max_accepts <= WIDTH


def run(args):
    with ExitStack() as stack:
        origins = [stack.enter_context(Origin(label)) for label in (b"A", b"B")]
        for origin in origins:
            Thread(target=origin.serve_forever, args=(.05,), daemon=True).start()
            stack.callback(origin.shutdown)
        directory = Path(stack.enter_context(TemporaryDirectory()))
        routes = directory / "routes.json"
        routes.write_bytes(origins[0].routes())
        token = directory / "admin.token"
        token.write_text("fixture\n")
        token.chmod(0o600)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            address = probe.getsockname()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE  # isolated ephemeral test certificate
        server = stack.enter_context(subprocess.Popen([
            args.binary, "--routes-file", str(routes), "--admin-token-file", str(token),
            "--port", str(address[1]),
        ]))
        stack.callback(server.kill)

        def connect():
            with socket.create_connection(address, timeout=TIMEOUT) as raw:
                return tls.wrap_socket(raw, server_hostname=HOST)

        def control(body=None, **headers):
            with closing(HTTPSConnection(*address, context=tls, timeout=TIMEOUT)) as client:
                headers["Authorization"] = "Bearer fixture"
                path = "/admin/routes"
                if body is None:
                    client.request("GET", path, headers=headers)
                else:
                    client.request("POST", path + "/apply", body, headers)
                response = client.getresponse()
                detail = response.read()
                assert response.status == 200, (response.status, detail)
                return response.headers["ETag"]

        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError(f"server exited with {server.returncode}")
            try:
                tag = control()
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError("server did not start")

        def publish(origin, batch):
            nonlocal tag
            updated = control(origin.routes(), **{"If-Match": tag, "Idempotency-Key": f"switch-{batch}"})
            assert updated and updated != tag
            tag = updated

        with ThreadPoolExecutor(max_workers=WIDTH) as workers:
            results = [measure(mode, batches, origins, connect, publish, workers)
                       for mode, batches in (("warm", args.rounds), ("cold", args.rounds),
                                             ("churn", args.switches + 1))]
        if not args.baseline:
            assert all(results), "capacity or connection reuse regression"
            check_boundaries(connect, origins[args.switches % 2])
        server.terminate()
        assert server.wait(timeout=5) == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--baseline", action="store_true", help="report capacity and reuse failures without asserting")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--switches", type=int, default=4, help="use 1000 for the full churn workload")
    options = parser.parse_args()
    if options.rounds < 2 or options.switches < 1:
        parser.error("need at least two rounds and one switch")
    run(options)
