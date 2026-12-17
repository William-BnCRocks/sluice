"""Linux loopback IPv6 proxy checks for an H2-enabled sluice-server and Python h2."""
import argparse
from contextlib import ExitStack, closing, contextmanager
import errno
from http.client import HTTPSConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from queue import Queue
import re
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, ResponseReceived, StreamEnded

from ingress_handover import AUTH, HOST, LAUNCH, TOKEN, Handler, echo, upgrade
from origin_queues import h2_events


V4, V6 = "127.0.0.1", "::1"
CLIENT_FIELDS = ("x-forwarded-for", "x-real-ip", "fly-client-ip")
SPOOF = {name: "192.0.2.1" for name in (*CLIENT_FIELDS, "x-forwarded-host")}


def capture(handler, path, fields):
    return dict(origin=handler.server.server_address[0], peer=handler.client_address[1],
                path=path, headers=[(k.lower(), v) for k, v in fields])


class HttpOrigin(Handler):
    def do_GET(self):
        info = capture(self, self.path, self.headers.items())
        if self.path == "/echo":
            self.server.upgrades.put(info)
            return super().do_GET()
        body = json.dumps(info).encode()
        self.send_response_only(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class H2Origin(BaseRequestHandler):
    def handle(self):
        peer = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
        peer.initiate_connection()
        self.request.sendall(peer.data_to_send())
        while data := self.request.recv(16384):
            for event in peer.receive_data(data):
                if isinstance(event, RequestReceived):
                    body = json.dumps(capture(self, dict(event.headers)[":path"], event.headers)).encode()
                    peer.send_headers(event.stream_id, [(":status", "200"), ("content-length", str(len(body)))])
                    peer.send_data(event.stream_id, body, end_stream=True)
            self.request.sendall(peer.data_to_send())


class Http6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class H2c6(ThreadingTCPServer):
    address_family = socket.AF_INET6
    daemon_threads = True


@contextmanager
def origins():
    # A port allocated on ::1 can already be in use on 127.0.0.1. Hold both
    # listeners from bind through shutdown, retrying any cross-family conflict.
    with ExitStack() as stack:
        for _ in range(16):
            six = Http6((V6, 0), HttpOrigin)
            try:
                four = ThreadingHTTPServer((V4, six.server_port), HttpOrigin)
                break
            except OSError as error:
                six.server_close()
                if error.errno != errno.EADDRINUSE:
                    raise
        else:
            raise AssertionError("no common IPv4/IPv6 port")
        stack.enter_context(six)
        stack.enter_context(four)
        h2c = stack.enter_context(H2c6((V6, 0), H2Origin))
        for server in (six, four):
            server.upgrades = Queue()
        for server in (six, four, h2c):
            worker = Thread(target=server.serve_forever, args=(.05,), daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(server.shutdown)
        yield six, h2c.server_address[1]


def routes(port, h2c_port, left=V6, right=V4):
    def route(prefix, address, **options):
        return dict(host=HOST, path_prefix=prefix, upstream_host=address, upstream_port=port,
                    preserve_host=False, **options)

    return json.dumps({"routes": [
        route("/left", left), route("/right", right), route("/echo", V6, allow_websocket=True),
        dict(route("/h2c", V6, upstream_h2c=True), upstream_port=h2c_port),
    ]}).encode()


def tls(protocol):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Isolated loopback process with an ephemeral leaf.
    ctx.set_alpn_protocols([protocol])
    return ctx


def http1(port, path, headers, body=None):
    with closing(HTTPSConnection(V6, port, timeout=5, context=tls("http/1.1"))) as conn:
        conn.connect()
        assert conn.sock.selected_alpn_protocol() == "http/1.1"
        conn.request("GET" if body is None else "POST", path, body, {"Host": HOST, **headers})
        resp = conn.getresponse()
        data = resp.read()
        assert resp.status == 200, (path, resp.status, data[:200])
        return resp.headers, data


def http2(port, path):
    with socket.create_connection((V6, port), timeout=5) as tcp, tls("h2").wrap_socket(tcp, server_hostname=HOST) as sock:
        assert sock.selected_alpn_protocol() == "h2"
        peer = H2Connection(config=H2Configuration(header_encoding="utf-8"))
        peer.initiate_connection()
        peer.send_headers(1, [(":method", "GET"), (":scheme", "https"), (":authority", HOST),
                              (":path", path), *SPOOF.items()], end_stream=True)
        sock.sendall(peer.data_to_send())
        status, body = None, bytearray()
        for event in h2_events(sock, peer):
            if isinstance(event, ResponseReceived):
                status = dict(event.headers)[":status"]
            if isinstance(event, DataReceived):
                body.extend(event.data)
            if isinstance(event, StreamEnded):
                assert status == "200", (path, status, body[:200])
                return body


@contextmanager
def service(binary, base, *args, inherited=True):
    cmd = [binary, "--admin-token-file", "token", *args]
    if inherited:
        with socket.socket(socket.AF_INET6) as listener:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((V6, 0))
            listener.listen()
            port = listener.getsockname()[1]
            fd = listener.fileno()
            proc = subprocess.Popen([sys.executable, "-c", LAUNCH, str(fd), *cmd, "--port", str(port)],
                                    cwd=base, pass_fds=(fd,))
    else:
        proc = subprocess.Popen([*cmd, "--https-bind", V6, "--port", "0"], cwd=base, stderr=subprocess.PIPE)
    try:
        if not inherited:
            # Let the kernel allocate a port without a bind/close/rebind race.
            assert select.select([proc.stderr], [], [], 8)[0], "IPv6 bind did not finish"
            line = proc.stderr.readline()
            match = re.search(rb"listening on https://\[::1\]:(\d+) ", line)
            assert match, line
            port = int(match[1])
        http1(port, "/healthz", {})
        yield port
        proc.terminate()
        assert proc.wait(timeout=8) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if proc.stderr:
            proc.stderr.close()


def check(info, path, address, port, *, preserve=False, h2c=False):
    assert info["origin"] == address and info["path"] == path, info
    authority = f"[{V6}]:{port}" if address == V6 else f"{V4}:{port}"
    expected = {name: V6 for name in CLIENT_FIELDS}
    expected["x-forwarded-host"] = HOST
    expected["x-forwarded-proto"] = "https"
    expected[":authority" if h2c else "host"] = HOST if preserve else authority
    for key, value in expected.items():
        assert [v for k, v in info["headers"] if k == key] == [value], (key, info)
    return info["peer"]


def check_ws(port, six, preserve):
    with socket.create_connection((V6, port), timeout=5) as tcp, tls("http/1.1").wrap_socket(tcp, server_hostname=HOST) as sock:
        upgrade(sock)
        check(six.upgrades.get(timeout=3), "/echo", V6, six.server_port, preserve=preserve)
        echo(sock, b"ipv6")
        echo(sock, b"", opcode=0x88)


def reject_invalid(binary, base, port, h2c_port):
    def reject(args, diagnostic):
        result = subprocess.run([binary, "--port", "0", "--admin-token-file", "token", *args],
                                cwd=base, capture_output=True, timeout=5)
        assert result.returncode > 0 and diagnostic in result.stderr, (args, result.stderr[:500])

    for host in ("[::1]", "::1%lo", "::1::2"):
        (base / "invalid.json").write_bytes(routes(port, h2c_port, left=host))
        reject(["--routes-file", "invalid.json"], b"route 0: expected_ip_or_localhost")
    for endpoint in ("::1:443", "[::1:443", "[::1%lo]:443", "[::1]:0"):
        reject(["--upstream", endpoint], b"InvalidUpstream")


def run(binary):
    with TemporaryDirectory() as tmp, origins() as (six, h2c_port):
        base = Path(tmp)
        (base / "token").write_text(TOKEN + "\n")
        (base / "token").chmod(0o600)
        port = six.server_port
        reject_invalid(binary, base, port, h2c_port)
        initial = routes(port, h2c_port)
        (base / "routes.json").write_bytes(initial)
        with service(binary, base, "--routes-file", "routes.json") as frontend:
            def verify(left, right):
                # Alternate address families while both pools have an idle socket.
                # The source port must stay stable within each origin's own pool.
                peers = {}
                for protocol in ("http/1.1", "h2", "http/1.1"):
                    for path, address in (("/left?q=1", left), ("/right?q=2", right)):
                        raw = http2(frontend, path) if protocol == "h2" else http1(frontend, path, SPOOF)[1]
                        peer = check(json.loads(raw), path, address, port)
                        assert peer == peers.setdefault(address, peer), (address, peer, peers)

            verify(V6, V4)
            check_ws(frontend, six, False)
            check(json.loads(http2(frontend, "/h2c")), "/h2c", V6, h2c_port, h2c=True)
            headers, current = http1(frontend, "/admin/routes", AUTH)
            assert current == initial
            swapped = routes(port, h2c_port, V4, V6)
            http1(frontend, "/admin/routes/apply", {**AUTH, "If-Match": headers["ETag"],
                                                   "Idempotency-Key": "swap"}, swapped)
            assert http1(frontend, "/admin/routes", AUTH)[1] == swapped
            verify(V4, V6)
        with service(binary, base, "--upstream", f"[{V6}]:{port}", inherited=False) as frontend:
            check(json.loads(http1(frontend, "/legacy", SPOOF)[1]), "/legacy", V6, port, preserve=True)
            check_ws(frontend, six, True)
        print("PASS IPv6 listener, pool reuse, route swap, h2c, WebSocket, CLI and invalid startup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    run(str(parser.parse_args().binary.resolve()))
