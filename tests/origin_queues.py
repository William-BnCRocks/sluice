"""Compare a held origin, a fast origin and health through the same TLS frontend."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPResponse, HTTPSConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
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
        self.next_entered = Event()
        self.next_release = Event()
        super().__init__(("127.0.0.1", 0), Handler)

    def get_request(self):
        result = super().get_request()
        self.accepts += 1
        return result


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_held_response(self):
        response, release = self.server.held_response
        self.wfile.write(response)
        self.wfile.flush()
        release.wait(6)
        self.close_connection = True

    def do_HEAD(self):
        if self.path == "/delayed-close":
            return self.send_held_response()
        if self.path == "/no-response":
            self.server.release.wait(4)
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        if self.path in ("/full-head", "/full-cors"):
            # Server and Date take two of the sixteen upstream slots.
            if self.path == "/full-cors":
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Origin", "https://app.example")
            for i in range(14 if self.path == "/full-head" else 12):
                self.send_header(f"X-Item-{i}", "ok")
        if self.path != "/unknown-length":
            self.send_header("Content-Length", "25")
        self.end_headers()

    def do_GET(self):
        if self.path == "/delayed-close":
            return self.send_held_response()
        if self.path == "/slow-head":
            # The complete head takes longer than the server's 1500ms default.
            # Every fragment arrives well inside the route's 1000ms idle limit.
            for fragment in (b"HTTP/1.1 ", b"200 OK\r\n", b"Content-Length: ", b"2\r\n"):
                self.wfile.write(fragment)
                time.sleep(.45)
            self.wfile.write(b"\r\nok")
            return
        if self.path == "/trickle":
            self.send_response(200)
            self.send_header("Content-Length", "40")
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"x")
                    time.sleep(.05)
            except (ConnectionResetError, BrokenPipeError):
                self.close_connection = True
            return
        if self.path in ("/unchanged", "/empty"):
            self.send_response(304 if self.path == "/unchanged" else 204)
            if self.path == "/unchanged":
                self.send_header("Content-Length", "17")
            self.end_headers()
            return
        if self.path == "/hold":
            self.server.entered.set()
            self.server.release.wait(4)
        if self.path == "/hold-next":
            self.server.next_entered.set()
            self.server.next_release.wait(4)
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


def route_meter(request, host, port):
    status, body, _, _ = request("localhost", "/metrics", headers={"Authorization": "Bearer fixture"})
    assert status == 200
    samples = dict(line.split() for line in body.decode().splitlines() if line and not line.startswith("#"))
    labels = f'{{route="/",host="{host}",upstream="127.0.0.1:{port}"}}'
    return (int(samples["sluice_route_request_duration_seconds_count" + labels]),
            float(samples["sluice_route_request_duration_seconds_sum" + labels]),
            int(samples.get("sluice_route_requests_canceled_total" + labels, 0)))


def check_framed_completion(origin, request):
    # Hold the origin socket open until the client has received the complete response.
    for method, response, expected, payload, length in (
        ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\n", 200, b"", "25"),
        ("GET", b"HTTP/1.1 204 No Content\r\n\r\n", 204, b"", None),
        ("GET", b"HTTP/1.1 304 Not Modified\r\nContent-Length: 17\r\n\r\n", 304, b"", "17"),
        ("GET", b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 200, b"ok", "2"),
        ("GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 200, b"ok", None),
    ):
        release = Event()
        origin.held_response = response, release
        try:
            status, body, _, headers = request("fast.test", "/delayed-close", method)
            assert (status, body, headers.get("Content-Length")) == (expected, payload, length), (response, status, body, headers)
            if b"Transfer-Encoding: chunked" in response:
                assert headers.get("Transfer-Encoding") == "chunked"
        finally:
            release.set()


def check_close_delimited(origin, port, tls):
    # Without a length or chunk terminator, only TLS distinguishes a complete
    # response from an interrupted one. Python suppresses ragged EOF by default.
    for complete in (True, False):
        release = Event()
        if complete:
            release.set()
        origin.held_response = b"HTTP/1.0 200 OK\r\n\r\nfirst", release
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp:
                with tls.wrap_socket(tcp, server_hostname="localhost", suppress_ragged_eofs=False) as sock:
                    sock.sendall(b"GET /delayed-close HTTP/1.0\r\nHost: limited.test\r\n\r\n")
                    received = bytearray()
                    try:
                        while data := sock.recv(4096):
                            received.extend(data)
                    except ssl.SSLEOFError:
                        assert not complete, "complete response missing close_notify"
                    else:
                        assert complete, "timed-out response received close_notify"
                    head, body = received.split(b"\r\n\r\n", 1)
                    assert b" 200 " in head and body == b"first", received
                    assert b"content-length:" not in head.lower() and b"transfer-encoding:" not in head.lower()
        finally:
            release.set()


def h2_events(sock, peer):
    from h2.events import StreamReset

    while True:
        data = sock.recv(8192)
        assert data, "peer closed before completing the stream"
        batch = peer.receive_data(data)
        sock.sendall(peer.data_to_send())
        for event in batch:
            assert not isinstance(event, StreamReset), event
            yield event


def check_head_lengths(port):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, ResponseReceived, StreamEnded

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp:
        with tls.wrap_socket(tcp, server_hostname="localhost") as conn:
            assert conn.selected_alpn_protocol() == "h2"
            client = H2Connection(config=H2Configuration(header_encoding="utf-8"))
            client.initiate_connection()
            replies = h2_events(conn, client)
            for path, lengths, items in (("/", ["25"], 0), ("/unknown-length", [], 0),
                                         ("/full-head", ["25"], 14), ("/full-cors", ["25"], 12)):
                stream = client.get_next_available_stream_id()
                client.send_headers(stream, [(":method", "HEAD"), (":scheme", "https"), (":authority", "fast.test"),
                                             (":path", path), ("origin", "https://app.example")], end_stream=True)
                conn.sendall(client.data_to_send())
                headers = []
                for event in replies:
                    if isinstance(event, ResponseReceived):
                        assert event.stream_id == stream
                        headers = event.headers
                    if isinstance(event, DataReceived):
                        assert not event.data, event
                    if isinstance(event, StreamEnded):
                        assert event.stream_id == stream
                        break
                assert dict(headers)[":status"] == "200", headers
                assert [v for k, v in headers if k == "content-length"] == lengths, headers
                assert [v for k, v in headers if k == "vary"] == ["Origin"], headers
                assert [v for k, v in headers if k == "access-control-allow-origin"] == ["https://app.example"], headers
                assert sum(k.startswith("x-item-") for k, _ in headers) == items, headers


def check_stream_cancellation(port, origin, request):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.errors import ErrorCodes
    from h2.events import DataReceived, ResponseReceived, StreamEnded

    # Keep the TLS connection open and complete a sibling request after canceling the held stream.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.set_alpn_protocols(["h2"])
    count, seconds, canceled = route_meter(request, "slow.test", origin.server_port)
    origin.entered.clear()
    origin.release.clear()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=4) as tcp:
            with tls.wrap_socket(tcp, server_hostname="localhost") as conn:
                assert conn.selected_alpn_protocol() == "h2"
                client = H2Connection(config=H2Configuration(header_encoding="utf-8"))
                client.initiate_connection()
                client.send_headers(1, [(":method", "GET"), (":scheme", "https"), (":authority", "slow.test"),
                                        (":path", "/hold")], end_stream=True)
                conn.sendall(client.data_to_send())
                assert origin.entered.wait(3)
                assert route_meter(request, "slow.test", origin.server_port) == (count, seconds, canceled)
                client.reset_stream(1, ErrorCodes.CANCEL)
                client.send_headers(3, [(":method", "GET"), (":scheme", "https"), (":authority", "localhost"),
                                        (":path", "/healthz")], end_stream=True)
                conn.sendall(client.data_to_send())
                status = None
                body = bytearray()
                while True:
                    data = conn.recv(8192)
                    assert data, "connection closed before the sibling response"
                    events = client.receive_data(data)
                    conn.sendall(client.data_to_send())
                    for event in events:
                        if isinstance(event, ResponseReceived) and event.stream_id == 3:
                            status = dict(event.headers)[":status"]
                        if isinstance(event, DataReceived) and event.stream_id == 3:
                            body.extend(event.data)
                    if any(isinstance(event, StreamEnded) and event.stream_id == 3 for event in events):
                        break
                assert (status, body) == ("200", b"ok")
                assert route_meter(request, "slow.test", origin.server_port) == (count, seconds, canceled + 1)
    finally:
        origin.release.set()
    assert request("slow.test")[:2] == (200, b"fast")
    after, _, cancellations = route_meter(request, "slow.test", origin.server_port)
    assert (after, cancellations) == (count + 1, canceled + 1)


def check_generation_change(origin, routes, request, publish):
    origin.entered.clear()
    origin.release.clear()
    with ThreadPoolExecutor(max_workers=2) as workers:
        old = workers.submit(request, "slow.test", "/hold")
        try:
            assert origin.entered.wait(3)
            publish([dict(routes[0], preserve_host=False), routes[1]], "change-host")
            new = workers.submit(request, "slow.test", "/hold-next")
            assert origin.next_entered.wait(3)
            origin.release.set()
            assert old.result()[:2] == (200, b"slow")
            # The old socket has finished and the only current socket is still busy.
            accepts = origin.accepts
            assert request("slow.test")[:2] == (200, b"slow")
            assert origin.accepts == accepts + 1, "reused the retired route's connection"
            assert request("slow.test")[:2] == (200, b"slow")
            assert origin.accepts == accepts + 1, "lost keep-alive within one generation"
        finally:
            origin.release.set()
            origin.next_release.set()
        assert new.result()[:2] == (200, b"slow")


def check_early_upload(client, downstream, origin, upstream, requests, replies):
    """Stall one origin, then spend the full initial window before acknowledging SETTINGS."""
    from h2.events import DataReceived, RequestReceived, ResponseReceived, SettingsAcknowledged, StreamEnded
    from h2.settings import SettingCodes

    origin.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 0})
    upstream.sendall(origin.data_to_send())
    stream = None
    acks = 0
    while stream is None or acks < 2:
        event = next(requests)
        if isinstance(event, RequestReceived):
            stream = event.stream_id
        if isinstance(event, SettingsAcknowledged):
            acks += 1

    # No downstream reads until the sibling is queued behind all four DATA frames.
    payload = (bytes(range(256)) * 256)[:-1]
    assert len(payload) == client.local_flow_control_window(1) == 65535
    size = client.max_outbound_frame_size
    for offset in range(0, len(payload), size):
        client.send_data(1, payload[offset:offset + size], end_stream=offset + size >= len(payload))
    client.send_headers(3, [(":method", "GET"), (":scheme", "https"), (":authority", "fast.test"),
                            (":path", "/")], end_stream=True)
    downstream.sendall(client.data_to_send())
    sibling = next(e for e in replies if isinstance(e, ResponseReceived))
    assert sibling.stream_id == 3 and dict(sibling.headers)[":status"] == "200"
    assert next(e for e in replies if isinstance(e, StreamEnded)).stream_id == 3

    origin.increment_flow_control_window(len(payload), stream_id=stream)
    upstream.sendall(origin.data_to_send())
    received = bytearray()
    for event in requests:
        if isinstance(event, DataReceived):
            received.extend(event.data)
            origin.acknowledge_received_data(event.flow_controlled_length, stream)
            upstream.sendall(origin.data_to_send())
        if isinstance(event, StreamEnded):
            assert event.stream_id == stream
            break
    assert received == payload, (len(received), len(payload))
    origin.send_headers(stream, [(":status", "200"), ("content-type", "application/grpc")])
    origin.send_headers(stream, [("grpc-status", "0")], end_stream=True)
    upstream.sendall(origin.data_to_send())
    response = next(e for e in replies if isinstance(e, ResponseReceived))
    assert response.stream_id == 1 and dict(response.headers)[":status"] == "200"
    assert next(e for e in replies if isinstance(e, StreamEnded)).stream_id == 1


def check_delayed_h2c_end(port, routes, publish, tls):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import StreamEnded

    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        publish([*routes, dict(host="trailers.test", upstream_host="127.0.0.1",
                               upstream_port=listener.getsockname()[1], upstream_h2c=True)],
                "delayed-h2c-end")
        tcp = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=4))
        downstream = stack.enter_context(tls.wrap_socket(tcp, server_hostname="localhost"))
        downstream.sendall(b"GET / HTTP/1.1\r\nHost: trailers.test\r\nConnection: keep-alive\r\n\r\n")
        upstream = stack.enter_context(listener.accept()[0])
        upstream.settimeout(4)
        origin = H2Connection(config=H2Configuration(client_side=False))
        origin.initiate_connection()
        upstream.sendall(origin.data_to_send())
        stream = next(e.stream_id for e in h2_events(upstream, origin) if isinstance(e, StreamEnded))
        origin.send_headers(stream, [(":status", "200"), ("content-length", "2")])
        origin.send_data(stream, b"ok", end_stream=False)
        upstream.sendall(origin.data_to_send())

        # The client has the entire body while the origin still owes trailers.
        with HTTPResponse(downstream) as response:
            response.begin()
            assert response.status == 200 and response.length == 2
            assert response.read() == b"ok"
            assert response.getheader("Connection", "").lower() == "close", response.getheaders()
        origin.send_headers(stream, [("x-finished", "yes")], end_stream=True)
        upstream.sendall(origin.data_to_send())
        assert downstream.recv(1) == b""


def check_body_ceiling(port, routes, publish, tls):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        publish([*routes, dict(host="upload.test", upstream_host="127.0.0.1",
                               upstream_port=listener.getsockname()[1], max_body_bytes=15000)], "limit-upload")
        head = b"POST / HTTP/1.1\r\nHost: upload.test\r\n"
        with socket.create_connection(("127.0.0.1", port), timeout=4) as tcp:
            with tls.wrap_socket(tcp, server_hostname="localhost") as client:
                client.sendall(head + b"Content-Length: 15001\r\nExpect: 100-continue\r\n\r\n")
                assert client.recv(128).startswith(b"HTTP/1.1 413 ")
        with socket.create_connection(("127.0.0.1", port), timeout=4) as tcp:
            with tls.wrap_socket(tcp, server_hostname="localhost") as client:
                client.sendall(head + b"Transfer-Encoding: chunked\r\n\r\n3a98\r\n" + b"a" * 15000 + b"\r\n")
                with listener.accept()[0] as upstream:
                    upstream.settimeout(4)
                    with upstream.makefile("rb") as wire:
                        assert wire.readline().startswith(b"POST / ")
                        while (line := wire.readline()) != b"\r\n":
                            assert line
                        received = 0
                        while received < 15000:
                            n = int(wire.readline(), 16)
                            assert n and wire.read(n) == b"a" * n and wire.read(2) == b"\r\n"
                            received += n
                        assert received == 15000
                        client.sendall(b"1\r\nb\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: fast.test\r\n\r\n")
                        with client.makefile("rb") as reply:
                            response = reply.read()
                        assert response.startswith(b"HTTP/1.1 413 ") and response.count(b"HTTP/1.1 ") == 1
                        assert wire.read() == b"", "over-limit upload reached origin or terminated cleanly"


def check_duplex(port, routes, publish, *, early=False, oversized=False):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, RequestReceived, ResponseReceived, StreamEnded, TrailersReceived

    def message(stream, expected):
        body = bytearray()
        for event in stream:
            assert not isinstance(event, StreamEnded), "premature END_STREAM"
            if isinstance(event, DataReceived):
                body.extend(event.data)
                if len(body) >= len(expected):
                    assert body == expected
                    return

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.set_alpn_protocols(["h2"])
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        rpc = dict(host="rpc.test", upstream_host="127.0.0.1",
                   upstream_port=listener.getsockname()[1], upstream_h2c=True)
        if oversized:
            rpc["max_body_bytes"] = 6
        publish([*routes, rpc], "limit-rpc" if oversized else "early-rpc" if early else "add-rpc")
        tcp = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=4))
        downstream = stack.enter_context(tls.wrap_socket(tcp, server_hostname="localhost"))
        assert downstream.selected_alpn_protocol() == "h2"
        client = H2Connection(config=H2Configuration(header_encoding="utf-8"))
        client.initiate_connection()
        client.send_headers(1, [(":method", "POST"), (":scheme", "https"), (":authority", "rpc.test"),
                                (":path", "/Chat/Talk"), ("content-type", "application/grpc"), ("te", "trailers")])
        downstream.sendall(client.data_to_send())
        upstream = stack.enter_context(listener.accept()[0])
        upstream.settimeout(4)
        origin = H2Connection(config=H2Configuration(client_side=False, header_encoding="utf-8"))
        origin.initiate_connection()
        upstream.sendall(origin.data_to_send())
        requests = h2_events(upstream, origin)
        replies = h2_events(downstream, client)
        if early:
            return check_early_upload(client, downstream, origin, upstream, requests, replies)
        head = next(e for e in requests if isinstance(e, RequestReceived))
        assert dict(head.headers)[":path"] == "/Chat/Talk" and head.stream_ended is None
        first, second = b"\0\0\0\0\1a", b"\0\0\0\0\1b"
        client.send_data(1, first)
        downstream.sendall(client.data_to_send())
        message(requests, first)
        if oversized:
            client.send_data(1, second, end_stream=True)
            downstream.sendall(client.data_to_send())
            reply = next(e for e in replies if isinstance(e, ResponseReceived))
            assert dict(reply.headers)[":status"] == "413"
            while data := upstream.recv(8192):
                for event in origin.receive_data(data):
                    assert not isinstance(event, (DataReceived, StreamEnded)), event
            return
        origin.send_headers(head.stream_id, [(":status", "200"), ("content-type", "application/grpc")])
        origin.send_data(head.stream_id, first)
        upstream.sendall(origin.data_to_send())
        assert dict(next(e for e in replies if isinstance(e, ResponseReceived)).headers)[":status"] == "200"
        message(replies, first)
        # Only the first reply allows the client to finish uploading.
        client.send_data(1, second, end_stream=True)
        downstream.sendall(client.data_to_send())
        message(requests, second)
        assert next(e for e in requests if isinstance(e, StreamEnded)).stream_id == head.stream_id
        origin.send_data(head.stream_id, second)
        origin.send_headers(head.stream_id, [("grpc-status", "0")], end_stream=True)
        upstream.sendall(origin.data_to_send())
        message(replies, second)
        trailers = next(e for e in replies if isinstance(e, TrailersReceived))
        assert dict(trailers.headers)["grpc-status"] == "0"
        assert next(e for e in replies if isinstance(e, StreamEnded)).stream_id == 1


def run(binary, rounds, http2):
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
        timed = dict(routes[0], host="idle.test", idle_timeout_ms=1000, connect_timeout_ms=500)
        initial_routes = [*routes, timed]
        initial_routes.append(dict(timed, host="limited.test", timeout_ms=1000, idle_timeout_ms=60000))
        table.write_text(json.dumps({"routes": initial_routes}))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        token_file = directory / "admin.token"
        token_file.write_text("fixture\n")
        os.chmod(token_file, 0o600)
        args = [binary, "--port", str(port), "--routes-file", str(table), "--admin-token-file", str(token_file),
                "--cors-origin", "https://app.example", "--io-timeout-ms", "1500"]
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
        assert request("idle.test", "/slow-head")[:2] == (200, b"ok")
        if http2:
            check_head_lengths(port)
        assert fast.accepts == slow.accepts == 1
        completed, elapsed, canceled = route_meter(request, "slow.test", slow.server_port)
        assert completed == rounds and elapsed >= rounds * .4 and canceled == 0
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
        check_framed_completion(fast, request)
        check_close_delimited(slow, port, tls)
        # The proxy has already committed 200 when the total budget expires.
        try:
            request("limited.test", "/trickle")
        except IncompleteRead as exc:
            assert 0 < len(exc.partial) < 40
        else:
            raise AssertionError("trickling body exceeded its total budget")
        assert request("localhost", "/healthz")[:2] == (200, b"ok")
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
        auth = {"Authorization": "Bearer fixture"}

        def publish(next_routes, key):
            status, _, _, headers = request("localhost", "/admin/routes", headers=auth)
            assert status == 200
            publication = {**auth, "If-Match": headers["ETag"], "Idempotency-Key": key}
            status, _, _, _ = request("localhost", "/admin/routes/apply", "POST", publication,
                                      json.dumps({"routes": next_routes}).encode())
            assert status == 200

        # Publish a replacement while an admitted request holds its old destination.
        assert request("localhost", "/admin/spans", headers=auth)[0] == 200  # leave room in the span ring
        trace_id, parent_id = "abcdef0123456789abcdef0123456789", "1234567890abcdef"
        traced_headers = {"traceparent": f"00-{trace_id}-{parent_id}-01"}
        old = route_meter(request, "slow.test", slow.server_port)
        slow.entered.clear()
        slow.release.clear()
        with ThreadPoolExecutor(max_workers=2) as workers:
            held = workers.submit(request, "slow.test", "/hold", headers=traced_headers)
            try:
                assert slow.entered.wait(3)
                assert route_meter(request, "slow.test", slow.server_port) == old
                publish([dict(routes[0], upstream_port=fast.server_port), routes[1]], "replace-origin")
                assert request("slow.test")[:2] == (200, b"fast")
                replacement = route_meter(request, "slow.test", fast.server_port)
                assert replacement[0] == 1 and replacement[2] == 0
                assert route_meter(request, "slow.test", slow.server_port) == old
                # Keep the original upstream open until its admission deadline expires.
                status, _, duration, _ = held.result()
                assert status == 504 and duration < 3, (status, duration)
                count, elapsed, canceled = route_meter(request, "slow.test", slow.server_port)
                assert (count, canceled) == (old[0] + 1, old[2]) and elapsed - old[1] >= 1.3
                assert route_meter(request, "slow.test", fast.server_port) == replacement
                for _ in range(5):
                    exported = json.loads(request("localhost", "/admin/spans", headers=auth)[1])
                    spans = exported["resourceSpans"][0]["scopeSpans"][0]["spans"]
                    traced = next((span for span in spans if span["traceId"] == trace_id), None)
                    if traced:
                        break
                assert traced and traced["parentSpanId"] == parent_id
                assert int(traced["endTimeUnixNano"]) - int(traced["startTimeUnixNano"]) >= 1_300_000_000
                assert {"key": "http.response.status_code", "value": {"intValue": "504"}} in traced["attributes"]
                assert request("localhost", "/healthz")[:2] == (200, b"ok")
            finally:
                slow.release.set()

        if http2:
            check_stream_cancellation(port, fast, request)

        # A successful response also keeps its route when the original configuration returns.
        previous = route_meter(request, "slow.test", fast.server_port)
        reinstated = route_meter(request, "slow.test", slow.server_port)
        fast.entered.clear()
        fast.release.clear()
        with ThreadPoolExecutor(max_workers=1) as workers:
            held = workers.submit(request, "slow.test", "/hold")
            try:
                assert fast.entered.wait(3)
                publish(routes, "restore-origin")
                assert request("slow.test")[:2] == (200, b"slow")
                assert route_meter(request, "slow.test", fast.server_port) == previous
                time.sleep(.15)
            finally:
                fast.release.set()
            assert held.result()[:2] == (200, b"fast")
        count, elapsed, canceled = route_meter(request, "slow.test", fast.server_port)
        assert (count, canceled) == (previous[0] + 1, previous[2]) and elapsed - previous[1] >= .14
        count, _, canceled = route_meter(request, "slow.test", slow.server_port)
        assert (count, canceled) == (reinstated[0] + 1, reinstated[2])

        # Keep making progress well inside the idle timer. The route budget
        # must truncate the committed response without appending a 504.
        publish([dict(routes[0], timeout_ms=1000), routes[1]], "limit-stream")
        before = route_meter(request, "slow.test", slow.server_port)
        try:
            request("slow.test", "/trickle")
        except IncompleteRead as exc:
            assert 1 < len(exc.partial) < 40 and exc.partial == b"x" * len(exc.partial)
        else:
            raise AssertionError("trickle outlived the route deadline")
        assert route_meter(request, "slow.test", slow.server_port) == (*before[:2], before[2] + 1)
        assert request("slow.test")[:2] == (200, b"slow")

        check_generation_change(slow, routes, request, publish)
        check_body_ceiling(port, routes, publish, tls)
        if http2:
            check_delayed_h2c_end(port, routes, publish, tls)
            check_duplex(port, routes, publish)
            check_duplex(port, routes, publish, early=True)
            check_duplex(port, routes, publish, oversized=True)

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
    ap.add_argument("--http2", action="store_true", help="check cancellation and duplex RPCs with Python h2")
    ap.add_argument("--rounds", type=int, default=5)
    opts = ap.parse_args()
    if opts.rounds < 1:
        ap.error("rounds must be positive")
    run(str(Path(opts.binary).resolve()), opts.rounds, opts.http2)
