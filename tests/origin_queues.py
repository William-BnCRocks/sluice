"""Compare a held origin, a fast origin and health through the same TLS frontend."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread, Timer
import time


class Origin(ThreadingHTTPServer):
    def __init__(self, label):
        self.label = label.encode()
        self.accepts = 0
        self.first_reuse = True
        self.entered = Event()
        self.release = Event()
        super().__init__(("127.0.0.1", 0), Handler)

    def get_request(self):
        result = super().get_request()
        self.accepts += 1
        return result


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        if self.path == "/no-response":
            self.server.release.wait(4)
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "25")
        self.end_headers()

    def do_GET(self):
        if self.path in ("/unchanged", "/empty"):
            self.send_response(304 if self.path == "/unchanged" else 204)
            if self.path == "/unchanged":
                self.send_header("Content-Length", "17")
            self.end_headers()
            return
        if self.path == "/hold":
            self.server.entered.set()
            self.server.release.wait(4)
        if self.path == "/near-cap":
            body = b"z" * 32720
            self.send_response_only(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/stale-once" and self.server.first_reuse:
            self.server.first_reuse = False
            self.close_connection = True
            return
        body = b"w" * 17000 if self.path == "/wide" else self.server.label
        self.send_response(200)
        if self.path == "/wide":
            for i in range(20):
                self.send_header(f"Example-{i}", "v" * 640)
            self.send_header("Example-" + "N" * 64, "present")
        if self.path == "/headers":
            self.send_header("Connection", "example-one")
            self.send_header("Connection", "example-two")
            self.send_header("Example-One", "removed")
            self.send_header("Example-Two", "removed")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionResetError, BrokenPipeError):
            pass

    def log_message(self, *args):
        pass


def run(binary, baseline, rounds):
    with ExitStack() as stack:
        slow, fast = (stack.enter_context(Origin(label)) for label in ("slow", "fast"))
        for origin in (slow, fast):
            thread = Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(origin.shutdown)
            stack.callback(origin.release.set)
        directory = Path(stack.enter_context(TemporaryDirectory()))
        routes = [dict(host=host, upstream_host="127.0.0.1", upstream_port=origin.server_port)
                  for host, origin in (("slow.test", slow), ("fast.test", fast))]
        table = directory / "routes.json"
        table.write_text(json.dumps({"routes": routes}))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        args = [binary, "--port", str(port), "--routes-file", str(table), "--admin-token", "fixture",
                "--cors-origin", "https://app.example"]
        if not baseline:
            args.append("--origin-queue-prototype")
        server = subprocess.Popen(args, stderr=subprocess.PIPE)

        def stop():
            server.terminate()
            try:
                server.wait(timeout=4)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            server.stderr.close()

        stack.callback(stop)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE  # freshly generated loopback test identity

        def request(host, path="/", method="GET", headers=None, body=None):
            start = time.monotonic()
            conn = HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
            try:
                conn.request(method, path, body=body, headers={"Host": host, **(headers or {})})
                reply = conn.getresponse()
                return reply.status, reply.read(), time.monotonic() - start, dict(reply.getheaders())
            finally:
                conn.close()

        for _ in range(150):
            if server.poll() is not None:
                raise RuntimeError(server.stderr.read().decode())
            try:
                if request("localhost", "/healthz")[0] == 200:
                    break
            except OSError:
                time.sleep(.02)
        else:
            raise AssertionError("service did not start")
        health_ms, fast_ms = [], []
        with ThreadPoolExecutor(max_workers=3) as workers:
            for _ in range(rounds):
                slow.entered.clear()
                slow.release.clear()
                held = workers.submit(request, "slow.test", "/hold")
                assert slow.entered.wait(3)
                timer = Timer(.450, slow.release.set)
                timer.start()
                try:
                    health = workers.submit(request, "localhost", "/healthz")
                    quick = workers.submit(request, "fast.test")
                    h, q = health.result(), quick.result()
                    assert h[:2] == (200, b"ok") and q[:2] == (200, b"fast")
                    if not baseline:
                        assert not slow.release.is_set(), "unrelated requests waited for the slow origin"
                    health_ms.append(h[2] * 1000)
                    fast_ms.append(q[2] * 1000)
                    assert held.result()[:2] == (200, b"slow")
                finally:
                    slow.release.set()
                    timer.cancel()
                    timer.join()
                assert request("fast.test")[:2] == (200, b"fast")
        print(json.dumps(dict(rounds=rounds, hold_ms=450, health_median_ms=round(median(health_ms), 2),
                              fast_median_ms=round(median(fast_ms), 2),
                              fast_requests=2 * rounds, fast_accepts=fast.accepts, slow_accepts=slow.accepts)), flush=True)
        if not baseline:
            assert fast.accepts == slow.accepts == 1
            for path, method, expected, length in (("/", "HEAD", 200, "25"),
                                                    ("/unchanged", "GET", 304, "17"),
                                                    ("/empty", "GET", 204, None)):
                status, body, _, headers = request("fast.test", path, method)
                assert (status, body, headers.get("Content-Length")) == (expected, b"", length)
            status, body, _, headers = request("fast.test", "/headers")
            assert status == 200 and body == b"fast"
            assert "Example-One" not in headers and "Example-Two" not in headers
            status, data, _, fields = request("fast.test", "/wide", headers={"Origin": "https://app.example"})
            assert (status, len(data)) == (200, 17000), (status, len(data))
            assert fields["Access-Control-Allow-Origin"] == "https://app.example"
            assert all(fields[f"Example-{i}"] == "v" * 640 for i in range(20))
            assert fields["Example-" + "N" * 64] == "present"
            assert request("fast.test", "/near-cap")[:2] == (200, b"z" * 32720)
            accepts = fast.accepts
            assert request("fast.test", "/stale-once")[:2] == (200, b"fast")
            assert fast.accepts == accepts + 1
            slow.release.clear()
            try:
                # http.client deliberately hides a HEAD body. Read the TLS stream to EOF instead.
                with socket.create_connection(("127.0.0.1", port), timeout=4) as tcp:
                    with tls.wrap_socket(tcp, server_hostname="localhost") as conn:
                        conn.sendall(b"HEAD /no-response HTTP/1.1\r\nHost: slow.test\r\nConnection: close\r\n\r\n")
                        with conn.makefile("rb") as reply:
                            head, body = reply.read().split(b"\r\n\r\n", 1)
                        assert head.startswith(b"HTTP/1.1 504 ") and body == b""
            finally:
                slow.release.set()
            # Publish a replacement while an admitted request holds its old destination.
            slow.entered.clear()
            slow.release.clear()
            with ThreadPoolExecutor(max_workers=2) as workers:
                held = workers.submit(request, "slow.test", "/hold")
                try:
                    assert slow.entered.wait(3)
                    auth = {"Authorization": "Bearer fixture"}
                    status, _, _, headers = request("localhost", "/admin/routes", headers=auth)
                    assert status == 200
                    changed = [dict(routes[0], upstream_port=fast.server_port), routes[1]]
                    publication = {**auth, "If-Match": headers["ETag"], "Idempotency-Key": "replace-origin"}
                    status, _, _, _ = request("localhost", "/admin/routes/apply", "POST",
                                              publication, json.dumps({"routes": changed}).encode())
                    assert status == 200
                    assert request("slow.test")[:2] == (200, b"fast")
                    # Keep the original upstream open until its admission deadline expires.
                    status, _, duration, _ = held.result()
                    assert status == 504 and duration < 3, (status, duration)
                    assert request("localhost", "/healthz")[:2] == (200, b"ok")
                finally:
                    slow.release.set()

            fast.entered.clear()
            fast.release.clear()
            with ThreadPoolExecutor(max_workers=1) as workers:
                admitted = workers.submit(request, "fast.test", "/hold")
                try:
                    assert fast.entered.wait(3)
                    server.terminate()
                    time.sleep(.65)
                    fast.release.set()
                    assert admitted.result()[:2] == (200, b"fast")
                    assert server.wait(timeout=3) == 0
                finally:
                    fast.release.set()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--rounds", type=int, default=5)
    opts = ap.parse_args()
    if opts.rounds < 1:
        ap.error("rounds must be positive")
    run(str(Path(opts.binary).resolve()), opts.baseline, opts.rounds)
