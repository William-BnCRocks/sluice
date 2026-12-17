"""Live HTTP/1 and HTTP/2 semantic parity against a capturing HTTP/1 origin."""
import argparse
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded

from origin_queues import h2_events
from static_cors import service

HOST = "parity.test"
LONG_NAME = "x-" + "n" * 63
ORIGIN = "https://app.example"


class Capture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        result = [self.path, self.headers.get_all("cookie", []), self.headers.get("x-middle"),
                  self.headers.get("authorization"), self.headers.get("x-browser")]
        data = json.dumps(result).encode()
        self.send_response_only(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", "application/json")
        if self.path == "/fields":
            for i in range(20):
                self.send_header(f"X-Item-{i}", str(i))
        if self.path == "/name":
            self.send_header(LONG_NAME, "present")
        self.send_header("Set-Cookie", "a=1")
        self.send_header("Set-Cookie", "b=2")
        self.end_headers()
        self.wfile.write(data)


def request(port, protocol, path, fields):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.set_alpn_protocols([protocol])
    if protocol == "http/1.1":
        conn = HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)
        try:
            conn.connect()
            assert conn.sock.selected_alpn_protocol() == protocol
            conn.request("GET", path, headers={"Host": HOST, **dict(fields)})
            resp = conn.getresponse()
            return resp.status, [(k.lower(), v) for k, v in resp.getheaders()], resp.read()
        finally:
            conn.close()

    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp:
        with tls.wrap_socket(tcp, server_hostname=HOST) as sock:
            assert sock.selected_alpn_protocol() == protocol
            peer = H2Connection(config=H2Configuration(header_encoding="utf-8",
                                                       normalize_outbound_headers=False))
            peer.initiate_connection()
            peer.send_headers(1, [(":method", "GET"), (":scheme", "https"),
                                  (":authority", HOST), (":path", path), *fields], end_stream=True)
            sock.sendall(peer.data_to_send())
            headers = []
            body = bytearray()
            for event in h2_events(sock, peer):
                if isinstance(event, ResponseReceived):
                    headers = event.headers
                if isinstance(event, DataReceived):
                    body.extend(event.data)
                if isinstance(event, StreamEnded):
                    return int(dict(headers)[":status"]), headers, bytes(body)


def check(port, protocol, case, path, fields):
    fields = [("origin", ORIGIN), *fields]
    expected = dict(fields)
    if case == "crumbs":
        if protocol == "h2":
            fields += [("cookie", "a=1"), ("x-middle", "ok"), ("cookie", "b=2")]
        else:
            fields += [("cookie", "a=1; b=2"), ("x-middle", "ok")]
    status, headers, body = request(port, protocol, path, fields)
    assert status == 200, f"status {status}"
    assert json.loads(body) == [path, ["a=1; b=2"] if case == "crumbs" else [],
                                "ok" if case == "crumbs" else None,
                                expected.get("authorization"), expected.get("x-browser")], "origin mismatch"
    assert [v for k, v in headers if k == "set-cookie"] == ["a=1", "b=2"], "Set-Cookie order"
    assert [v for k, v in headers if k == "access-control-allow-origin"] == [ORIGIN], "CORS"
    if case == "fields":
        for i in range(20):
            assert (f"x-item-{i}", str(i)) in headers, f"missing item {i}"
    if case == "name":
        assert (LONG_NAME, "present") in headers, "65-byte field name lost"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    args = parser.parse_args()
    cases = [
        ("small", "/small", []),
        ("crumbs", "/crumbs", []),
        ("browser", "/browser", [("x-browser", "b" * 3072)]),
        ("auth", "/auth", [("authorization", "Bearer " + "a" * 1024)]),
        ("target", "/signed?q=" + "t" * 1024, []),
        ("fields", "/fields", []),
        ("name", "/name", []),
    ]
    failed = 0
    with TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Capture) as origin:
        routes = Path(tmp) / "routes.json"
        routes.write_text(json.dumps({"routes": [
            dict(host=HOST, upstream_host="127.0.0.1", upstream_port=origin.server_port)
        ]}))
        thread = Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            with service(args.binary, tmp, ORIGIN, routes=routes) as port:
                for case, path, fields in cases:
                    for protocol in ("http/1.1", "h2"):
                        try:
                            check(port, protocol, case, path, fields)
                        except (AssertionError, OSError, ValueError) as error:
                            print(protocol, case, "FAIL", error)
                            failed += 1
                        else:
                            print(protocol, case, "PASS")
        finally:
            origin.shutdown()
            thread.join()
    if failed:
        raise SystemExit(f"{failed} parity checks failed")


if __name__ == "__main__":
    main()
