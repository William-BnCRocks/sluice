"""Verify complete HTTP/3 metrics scrapes with aioquic and a generated mutual-TLS chain."""
import asyncio
import json
from pathlib import Path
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
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Client) as client:
        stream = client._quic.get_next_available_stream_id()
        client.http.send_headers(stream, [
            (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
            (b":path", path.encode()),
            *([(b"origin", origin)] if origin is not None else []),
            *([(b"authorization", b"Bearer fixture-token")] if authorized else []),
            *([(b"traceparent", b"invalid")] if duplicate_parent else []),
            (b"traceparent", f"00-{TRACE}-{PARENT}-01".encode()),
        ], end_stream=True)
        client.transmit()
        result = await asyncio.wait_for(client.finished, 8)
        if origin is not None:
            assert [value for name, value in client.response_headers
                    if name == b"access-control-allow-origin"] == [origin], client.response_headers
        return result


def run(binary, directory, count):
    chain = directory / "certs"
    table = directory / "routes.json"
    table.write_text(json.dumps({"routes": [
        dict(host=f"app{i:03}.test", path_prefix="/api", upstream_host="127.0.0.1", upstream_port=9001)
        for i in range(count)]}))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = "https://app.example" if count == 1 else "https://" + "a" * (384 - len("https://"))
    proc = subprocess.Popen([binary, "--port", str(port), "--mtls-dir", str(chain), "--routes-file", str(table),
                             "--admin-token", "fixture-token", "--cors-origin", origin, "--h3-max", "12"])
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
