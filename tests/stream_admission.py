"""Exercise per-origin streaming admission through a real Sluice TLS listener."""
from contextlib import ExitStack
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import re
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Event, Thread
import time


LOOPBACK = "127.0.0.1"


class Origin(ThreadingHTTPServer):
    # The scheduler can open an entire batch of borrowed connections at once.
    request_queue_size = 64


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        release = Event()
        self.server.arrivals.put((self.path, release))
        try:
            if self.path == "/stall":
                # No committed headers. The active idle deadline should fire.
                self.server.stop.wait(8)
                self.close_connection = True
                return
            self.send_response(200)
            self.send_header("Content-Length", "128")
            self.end_headers()
            # Keep active streams inside the 1s idle deadline while queued
            # streams get no progress at all.
            for i in range(128):
                if self.server.stop.is_set():
                    self.close_connection = True
                    return
                self.wfile.write(b"x")
                if release.wait(.1):
                    self.wfile.write(b"x" * (127 - i))
                    return
        except OSError:
            self.close_connection = True

    def log_message(self, *args):
        pass


def bound_port(server, log):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        startup = os.pread(log.fileno(), 65536, 0)
        if server.poll() is not None:
            raise RuntimeError(startup.decode(errors="replace"))
        match = re.search(rb"listening on https://127\.0\.0\.1:(\d+)\s", startup)
        if match:
            return int(match[1])
        time.sleep(.02)
    raise TimeoutError("no bound port in server startup log")


def run(binary):
    tls = ssl._create_unverified_context()  # ephemeral loopback certificate
    tls.set_alpn_protocols(["http/1.1"])

    def send(host, path):
        client = HTTPSConnection(LOOPBACK, port, context=tls, timeout=5)
        stack.callback(client.close)
        client.request("GET", path, headers={"Host": host + ".test", "Connection": "keep-alive"})
        return client

    def arrived(expected):
        path, release = origin.arrivals.get(timeout=3)
        assert path == expected, (path, expected)
        return release

    def finish(client, status=200):
        response = client.getresponse()
        body = response.read()
        assert response.status == status, (response.status, body)
        if status == 200:
            assert body == b"x" * 128, body
        client.close()

    def saturate():
        # Thirty streams alone must trigger borrowing up to the protected
        # limit. Do not seed demand with the two waiters or ordinary traffic.
        clients = {f"/stream/{i}": send("wait", f"/stream/{i}") for i in range(30)}
        active = {}
        for _ in range(30):
            path, release = origin.arrivals.get(timeout=3)
            assert path in clients and path not in active, path
            active[path] = release
        for path in ("/waiting", "/second"):
            clients[path] = send("wait", path)
        return clients, active

    with ExitStack() as stack:
        origin = stack.enter_context(Origin((LOOPBACK, 0), Handler))
        origin.arrivals = Queue()
        origin.stop = Event()
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        stack.callback(worker.join)
        stack.callback(origin.shutdown)
        stack.callback(origin.stop.set)

        def route(host, **options):
            return dict(host=host + ".test", upstream_host=LOOPBACK,
                        upstream_port=origin.server_port, **options)

        routes = [
            route("wait", streaming=True, queue_timeout_ms=10000, idle_timeout_ms=1000),
            route("expire", streaming=True, queue_timeout_ms=1700, idle_timeout_ms=10000),
            route("ordinary", timeout_ms=10000, idle_timeout_ms=5000),
        ]
        directory = Path(stack.enter_context(TemporaryDirectory()))
        table, token = directory / "routes.json", directory / "token"
        table.write_text(json.dumps({"routes": routes}))
        token.touch(mode=0o600)
        token.write_text("fixture\n")
        log = stack.enter_context(TemporaryFile())
        server = subprocess.Popen([binary, "--port", "0", "--routes-file", str(table),
                                   "--admin-token-file", str(token), "--drain-timeout-ms", "500"],
                                  stderr=log)
        try:
            port = bound_port(server, log)
            # Each observed upstream head is a barrier. Keep all 30 bodies
            # unfinished until both ordinary requests are active concurrently.
            clients, active = saturate()
            queued_at = time.monotonic()
            expired = send("expire", "/expired")
            ordinary = []
            for i in range(2):
                path = f"/ordinary/{i}"
                ordinary.append((send("ordinary", path), arrived(path)))
            for client, release in ordinary:
                release.set()
                finish(client)

            # The 1700ms queue expiry is also a clock for the requests with a
            # 1000ms idle limit. Both must still be eligible after that wait.
            finish(expired, 504)
            assert time.monotonic() - queued_at >= 1, "queue deadline fired prematurely"
            assert origin.arrivals.empty(), "stream consumed a protected slot"
            for release in active.values():
                release.set()
            admitted = [origin.arrivals.get(timeout=3) for _ in range(2)]
            assert {path for path, _ in admitted} == clients.keys() - active.keys(), admitted
            for _, release in admitted:
                release.set()
            for client in clients.values():
                finish(client)

            stalled = send("wait", "/stall")
            arrived("/stall")
            finish(stalled, 504)

            # Return to saturation, then drain with active and queued streams.
            # Leave the bodies held through the grace period.
            saturate()
            probe = send("ordinary", "/probe")
            arrived("/probe").set()
            finish(probe)
            assert origin.arrivals.empty()
            server.terminate()
            assert server.wait(timeout=5) == 0, server.returncode
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()


if __name__ == "__main__":
    run(sys.argv[1])
