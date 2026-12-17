"""Linux admission interop through the production TLS listener and route API."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.client import HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory
import array
import json
import socket
import ssl
import struct
import subprocess
import sys
import time


def run(binary):
    first, second = bytes(range(16, 32)), bytes(range(32, 48))
    auth = {"Authorization": "Bearer fixture"}
    tls = ssl._create_unverified_context()  # ephemeral local test certificate
    attempts = set()

    def document(target, host="app.test"):
        return json.dumps({"routes": [{"host": host, "admission_target": target.hex()}]}).encode()

    def request(path="/", headers=None, body=None):
        conn = HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
        try:
            conn.request("POST" if body else "GET", path, body, headers or {"Host": "app.test"})
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    @contextmanager
    def server():
        proc = subprocess.Popen(args)
        try:
            for _ in range(150):
                assert proc.poll() is None, proc.returncode
                try:
                    if request("/readyz")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(.02)
            else:
                raise TimeoutError("server startup")
            yield
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise

    def publish(target, host="app.test"):
        status, headers, _ = request("/admin/routes", auth)
        assert status == 200
        doc = document(target, host)
        update = {**auth, "If-Match": headers["ETag"], "Idempotency-Key": target.hex()}
        result = request("/admin/routes/apply", update, doc)
        assert result[0] == 200, result
        status, current, live = request("/admin/routes", auth)
        assert status == 200 and live == doc and current["ETag"] != headers["ETag"]
        return live

    def accept(target):
        control = stack.enter_context(listeners[target].accept()[0])
        control.settimeout(3)
        frame = control.recv(41)
        magic, reserved, actual, attempt, deadline = struct.unpack(">4sI16sQQ", frame)
        assert (magic, reserved, actual) == (b"UAD1", 0, target)
        assert attempt and attempt not in attempts and deadline > time.monotonic_ns()
        attempts.add(attempt)
        return control, attempt

    def check_count(expected):
        status, _, metrics = request("/metrics", auth)
        assert status == 200
        series = b'sluice_route_request_duration_seconds_count{route="/",host="app.test",upstream="admission"}'
        samples = [line.split()[1] for line in metrics.splitlines() if line.startswith(series)]
        assert samples == [str(expected).encode()], samples

    def grant(target):
        control, attempt = accept(target)
        client, peer = socket.socketpair()
        stack.enter_context(peer)
        peer.settimeout(3)
        with client:
            client.setblocking(False)
            control.sendmsg([struct.pack(">4sB3xQ", b"UAR1", 0, attempt)],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [client.fileno()]))])
        return control, peer

    def read_head(peer):
        head = b""
        while b"\r\n\r\n" not in head:
            data = peer.recv(4096)
            assert data and len(head) < 16384, head
            head += data
        assert b"\r\nhost: app.test\r\n" in head.lower(), head
        return head.split(b" ", 2)[1]

    def swap_under_load():
        # Hold every private and borrowed grant through publication. Reading
        # each head is the barrier that proves even the last loan is live.
        granted = 32
        clients = []
        old = []
        paths = [f"/swap/{i}" for i in range(granted + 16)]
        for path in paths:
            conn = HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
            stack.callback(conn.close)
            conn.request("GET", path, headers={"Host": "app.test"})
            clients.append(conn)
            if len(clients) <= granted:
                control, peer = grant(first)
                old.append((control, peer))
                assert read_head(peer) == path.encode()
        publish(second)
        for control, peer in old:
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold")
        for control, peer in old:
            assert peer.recv(1) == control.recv(1) == b""
        new = [grant(second) for _ in range(16)]
        assert {read_head(peer) for _, peer in new} == {p.encode() for p in paths[granted:]}
        for _, peer in new:
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew")
        for index, conn in enumerate(clients):
            response = conn.getresponse()
            result = response.status, response.read()
            assert result == (200, b"old" if index < granted else b"new"), (index, result)

    def finish(peer, future):
        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        status, _, body = future.result()
        assert (status, body) == (200, b"ok"), (status, body)

    with ExitStack() as stack:
        directory = Path(stack.enter_context(TemporaryDirectory()))
        worker = stack.enter_context(ThreadPoolExecutor(max_workers=2))
        listeners = {}
        for target in (first, second):
            listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
            listener.settimeout(3)
            listener.bind(str(directory / (target.hex() + ".sock")))
            listener.listen()
            listeners[target] = listener
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        routes, token = directory / "routes.json", directory / "token"
        routes.write_bytes(document(first))
        token.write_text("fixture\n")
        token.chmod(0o600)
        args = [binary, "--port", str(port), "--admin-token-file", str(token),
                "--routes-file", str(routes)]
        for extra, reason in [([], b"admission_not_configured"),
                              (["--admission-dir", str(directory), "--disable-origin-queue"],
                               b"AdmissionRequiresManagedQueue")]:
            result = subprocess.run(args + extra, capture_output=True, timeout=6)
            assert result.returncode and reason in result.stderr, result
        args += ["--admission-dir", str(directory)]
        with server():
            pending = worker.submit(request)
            control, peer = grant(first)
            read_head(peer)
            finish(peer, pending)
            # Reuse the same stream, then retire it during an assigned request.
            pending = worker.submit(request)
            read_head(peer)
            live = publish(second)
            check_count(1)
            finish(peer, pending)
            check_count(2)
            assert control.recv(1) == peer.recv(1) == b""
            pending = worker.submit(request)
            control, peer = grant(second)
            read_head(peer)
            control.close()
            assert peer.recv(1) == b""
            assert pending.result()[0] in (502, 503)
            routes.write_bytes(live)
        # A restart creates a new scheduler and attempt namespace.
        attempts.clear()
        with server():
            pending = worker.submit(request)
            control, attempt = accept(second)
            control.sendall(struct.pack(">4sB3xQ", b"UAR1", 1, attempt))
            assert pending.result()[0] in (502, 503)
            assert control.recv(1) == b""
            pending = worker.submit(request)
            control, peer = grant(second)
            read_head(peer)
            finish(peer, pending)
            control.close()
            assert peer.recv(1) == b""

        attempts.clear()
        routes.write_bytes(document(first))
        with server():
            swap_under_load()

        attempts.clear()
        routes.write_bytes(document(first))
        with server():
            # A provider at capacity declines a speculative loan. The queued
            # request must still be able to reuse a private stream.
            clients = []
            streams = []
            for i in range(16):
                client = HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
                stack.callback(client.close)
                client.request("GET", f"/hold/{i}", headers={"Host": "app.test"})
                clients.append(client)
                _, peer = grant(first)
                streams.append(peer)
                assert read_head(peer) == f"/hold/{i}".encode()
            pending = worker.submit(request, "/queued")
            control, attempt = accept(first)
            control.sendall(struct.pack(">4sB3xQ", b"UAR1", 2, attempt))
            assert control.recv(1) == b""
            reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            streams[0].sendall(reply)
            assert read_head(streams[0]) == b"/queued"
            finish(streams[0], pending)
            for peer in streams[1:]:
                peer.sendall(reply)
            for client in clients:
                response = client.getresponse()
                assert (response.status, response.read()) == (200, b"ok")

        attempts.clear()
        routes.write_bytes(document(first))
        with server():
            # Cancel an unfinished dial before trying the replacement. A
            # subsequent publication removing this host must stop the request.
            pending = worker.submit(request)
            old_control, _ = accept(first)
            publish(second)
            assert old_control.recv(1) == b""
            new_control, _ = accept(second)
            publish(first, host="other.test")
            assert new_control.recv(1) == b""
            assert pending.result()[0] == 503


if __name__ == "__main__":
    run(sys.argv[1])
