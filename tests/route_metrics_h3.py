"""Verify complete HTTP/3 metrics scrapes with aioquic and a generated mutual-TLS chain."""
import asyncio
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


TRACE = "0123456789abcdef0123456789abcdef"
PARENT = "9876543210123456"


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.finished = asyncio.get_running_loop().create_future()
        self.body = bytearray()
        self.status = None
        self.response_headers = []

    def quic_event_received(self, event):
        for received in self.http.handle_event(event):
            if isinstance(received, HeadersReceived):
                self.response_headers.extend(received.headers)
                self.status = int(dict(received.headers)[b":status"])
            elif isinstance(received, DataReceived):
                self.body.extend(received.data)
            if getattr(received, "stream_ended", False) and not self.finished.done():
                self.finished.set_result((self.status, bytes(self.body)))


async def get(config, port, path, duplicate_parent=False, authorized=True, origin=None):
    status, body, _ = await request(config, port, path, duplicate_parent=duplicate_parent,
                                    authorized=authorized, origin=origin)
    return status, body


async def request(config, port, path, method=b"GET", duplicate_parent=False, authorized=True, origin=None,
                  fields=()):
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Client) as client:
        stream = client._quic.get_next_available_stream_id()
        client.http.send_headers(stream, [
            (b":method", method), (b":scheme", b"https"), (b":authority", b"localhost"),
            (b":path", path.encode()),
            *([(b"origin", origin)] if origin is not None else []),
            *fields,
            *([(b"authorization", b"Bearer fixture-token")] if authorized else []),
            *([(b"traceparent", b"invalid")] if duplicate_parent else []),
            (b"traceparent", f"00-{TRACE}-{PARENT}-01".encode()),
        ], end_stream=True)
        client.transmit()
        status, body = await asyncio.wait_for(client.finished, 8)
        if origin is not None:
            assert [value for name, value in client.response_headers
                    if name == b"access-control-allow-origin"] == [origin], client.response_headers
        return status, body, client.response_headers


def origin_limit(binary):
    help_text = subprocess.run([binary, "--help"], capture_output=True, timeout=10).stderr.decode()
    return int(re.search(r"--cors-origin .* at most (\d+) bytes", help_text).group(1))


def run(binary, directory, count):
    chain = directory / "certs"
    table = directory / "routes.json"
    table.write_text(json.dumps({"routes": [
        dict(host=f"app{i:03}.test", path_prefix="/api", upstream_host="127.0.0.1", upstream_port=9001)
        for i in range(count)]}))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = "https://app.example" if count == 1 else "https://" + "a" * (origin_limit(binary) - len("https://"))
    token_file = directory / "admin.token"
    token_file.write_text("fixture-token\n")
    os.chmod(token_file, 0o600)
    proc = subprocess.Popen([binary, "--port", str(port), "--mtls-dir", str(chain), "--routes-file", str(table),
                             "--admin-token-file", str(token_file), "--cors-origin", origin, "--h3-max", "13"])
    try:
        for _ in range(300):
            if proc.poll() is not None:
                raise RuntimeError(f"server exited with {proc.returncode}")
            if (chain / "client.key").exists():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    pass
            time.sleep(0.05)
        else:
            raise RuntimeError("TLS listener did not start")
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost",
                                max_stream_data=512, idle_timeout=6)
        cfg.load_verify_locations(cafile=str(chain / "ca.pem"))
        cfg.load_cert_chain(chain / "client.crt", chain / "client.key")
        for i in range(2):
            status, data = asyncio.run(get(cfg, port, "/metrics"))
            assert status == 200 and b"# TYPE sluice_route_requests_canceled_total counter\n" in data
            assert sum(line.startswith(b"sluice_route_request_duration_seconds_count{") and b'.test"' in line
                       for line in data.splitlines()) == count
            if i == 0 and count == 1:
                assert 512 < len(data) <= 8192
            if count == 256:
                assert len(data) > 65536 and b'host="app255.test"' in data
        for path, expected in [("/api/jobs/demo", 200), ("/api/jobs/demo/extra", 404), ("/upload", 404),
                               ("/events", 404), ("/healthz", 200)]:
            assert asyncio.run(get(cfg, port, path))[0] == expected
        status, data = asyncio.run(get(cfg, port, "/metrics"))
        assert status == 200
        assert b'sluice_route_request_duration_seconds_count{route="/api/jobs/:id",host="",upstream=""} 1\n' in data
        assert b'sluice_route_request_duration_seconds_count{route="unmatched",host="",upstream=""} 3\n' in data
        assert asyncio.run(get(cfg, port, "/healthz", duplicate_parent=True))[0] == 200
        status, data = asyncio.run(get(cfg, port, "/admin/spans"))
        assert status == 200 and len(data) > 512
        spans = json.loads(data)["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert sum(s["traceId"] == TRACE and s.get("parentSpanId") == PARENT for s in spans) == 8
        assert any(s["traceId"] != TRACE and not s.get("parentSpanId") for s in spans)
        assert asyncio.run(get(cfg, port, "/healthz", origin=origin.encode()))[0] == 200
        status, data, fields = asyncio.run(request(cfg, port, "/admin/spans", b"OPTIONS", authorized=False,
                                                   origin=origin.encode(), fields=[
                                                       (b"access-control-request-method", b"GET"),
                                                       (b"access-control-request-headers", b"authorization"),
                                                       (b"referer", origin.encode() + b"/"),
                                                       (b"sec-fetch-mode", b"cors"),
                                                       (b"sec-fetch-site", b"same-site")]))
        assert (status, data) == (204, b""), (status, fields)
        assert sorted((name, value) for name, value in fields if name.startswith(b"access-control-")) == [
            (b"access-control-allow-headers", b"Authorization"),
            (b"access-control-allow-methods", b"GET, POST, OPTIONS"),
            (b"access-control-allow-origin", origin.encode())], fields
        cfg.max_stream_data = 8
        status, data = asyncio.run(get(cfg, port, "/admin/spans", authorized=False))
        assert (status, data) == (401, b"")
        print(f"Verified eight traced HTTP/3 responses with {count} route(s) and a 512-byte receive window.")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        for count in (1, 256):
            run(str(Path(sys.argv[1]).resolve()), Path(tmp), count)
