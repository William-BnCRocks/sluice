"""Linux loopback test for the standalone streaming upload example.

Run python3 tests/stream_upload.py examples/stream-upload/zig-out/bin/stream-upload
with the h2 package installed. HTTP/1.1 runs over plain TCP and TLS; HTTP/2
runs over TLS with the server's ephemeral certificate.
"""
import argparse
from collections import namedtuple
from contextlib import ExitStack
import random
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import time
import zlib

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset
from h2.exceptions import StreamClosedError


CAP = 1024 * 1024
# HTTP/1.1 shares its buffer between the head and body. HTTP/2 caps the body separately.
BUFFERED = 16 * 1024
H2_BUFFERED = 8 * 1024
SLOTS = 4
TIMEOUT = 10
STATUS = re.compile(r"((?:active \S+ bytes=\d+\n)*)completed=(\d+) aborted=(\d+) last_abort=(\w+)\n")
Status = namedtuple("Status", "active completed aborted last_abort")


def receipt(name, data):
    prefix = f"{name} " if name else ""
    return f"{prefix}bytes={len(data)} crc32={zlib.crc32(data):08x}\n".encode()


def head(method, path, *fields):
    return "\r\n".join([f"{method} {path} HTTP/1.1", "Host: localhost", *fields, "", ""]).encode()


def chunked(data, rng, trailer=b""):
    out = []
    while data:
        n = rng.randrange(1, 40000)
        out.append(b"%x\r\n%s\r\n" % (len(data[:n]), data[:n]))
        data = data[n:]
    out.append(b"0\r\n" + trailer + b"\r\n")
    return b"".join(out)


def read_response(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        assert chunk, ("closed before response head", data)
        data += chunk
    raw, _, body = data.partition(b"\r\n\r\n")
    lines = raw.decode().split("\r\n")
    fields = dict((k.strip().lower(), v.strip()) for k, v in (line.split(":", 1) for line in lines[1:]))
    length = int(fields.get("content-length", "0"))
    while len(body) < length:
        chunk = sock.recv(65536)
        assert chunk, ("closed before response body", lines[0], body)
        body += chunk
    return int(lines[0].split()[1]), body[:length]


class Server:
    def __init__(self, stack, binary, tls):
        self.tls = tls
        self.proc = stack.enter_context(subprocess.Popen(
            [binary, "--port", "0"] + (["--tls"] if tls else []), stderr=subprocess.PIPE))
        stack.callback(self.proc.kill)
        assert select.select([self.proc.stderr], [], [], TIMEOUT)[0], "startup timed out"
        line = self.proc.stderr.readline()
        match = re.fullmatch(rb"stream-upload listening on https?://127\.0\.0\.1:(\d+)\n", line)
        assert match, line
        self.port = int(match[1])

    def connect(self, alpn="http/1.1"):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        if not self.tls:
            return sock
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # ephemeral loopback certificate
        context.set_alpn_protocols([alpn])
        sock = context.wrap_socket(sock, server_hostname="localhost")
        assert sock.selected_alpn_protocol() == alpn, sock.selected_alpn_protocol()
        return sock

    def request(self, method, path, body=b"", *fields):
        with self.connect() as sock:
            sock.sendall(head(method, path, f"Content-Length: {len(body)}", *fields) + body)
            return read_response(sock)

    def status(self):
        code, body = self.request("GET", "/uploads")
        assert code == 200, (code, body)
        return parse_status(body)

    def wait(self, predicate):
        end = time.monotonic() + TIMEOUT
        while not predicate(status := self.status()):
            assert time.monotonic() < end, status
            time.sleep(.01)
        return status

    def stop(self):
        self.proc.send_signal(signal.SIGINT)
        assert self.proc.wait(TIMEOUT) == 0


def parse_status(body):
    match = STATUS.fullmatch(body.decode())
    assert match, body
    active = {name: int(n) for name, n in re.findall(r"active (\S+) bytes=(\d+)", match[1])}
    return Status(active, int(match[2]), int(match[3]), match[4])


def expect_outcome(before, after, completed=0, aborted=0, reason=None):
    assert after.completed == before.completed + completed, (before, after)
    assert after.aborted == before.aborted + aborted, (before, after)
    assert reason is None or after.last_abort == reason, (before, after)


def check_headers_first(server, rng):
    data = rng.randbytes(3 * BUFFERED)
    before = server.status()
    with server.connect() as sock:
        # No Expect header: the stream route opens from the head alone.
        sock.sendall(head("PUT", "/uploads/fixed", f"Content-Length: {len(data)}"))
        server.wait(lambda s: s.active.get("fixed") == 0)
        sock.sendall(data[:5000])
        server.wait(lambda s: s.active.get("fixed") == 5000)
        assert not select.select([sock], [], [], 0)[0], "answered before the body ended"
        sock.sendall(data[5000:])
        assert read_response(sock) == (201, receipt("fixed", data))
    after = server.status()
    assert "fixed" not in after.active, after
    expect_outcome(before, after, completed=1)


def check_chunked(server, rng):
    for name, size in (("chunked", 4 * BUFFERED), ("exact", CAP)):
        data = rng.randbytes(size)
        before = server.status()
        with server.connect() as sock:
            sock.sendall(head("PUT", f"/uploads/{name}", "Transfer-Encoding: chunked") +
                         chunked(data, rng, b"x-note: done\r\n"))
            assert read_response(sock) == (201, receipt(name, data))
        expect_outcome(before, server.status(), completed=1)


def check_cap(server, rng):
    before = server.status()
    with server.connect() as sock:
        sock.sendall(head("PUT", "/uploads/declared", f"Content-Length: {CAP + 1}"))
        assert read_response(sock)[0] == 413
    # Rejected from the head: the open callback never ran.
    expect_outcome(before, server.status())

    with server.connect() as sock:
        sock.sendall(head("PUT", "/uploads/over", "Transfer-Encoding: chunked") +
                     chunked(rng.randbytes(CAP + 1), rng))
        assert read_response(sock)[0] == 413
    expect_outcome(before, server.status(), aborted=1, reason="too_large")


def check_validator(server, rng):
    data = rng.randbytes(BUFFERED + 1)
    crc = zlib.crc32(data)
    before = server.status()
    assert server.request("PUT", "/uploads/good", data, f"x-crc32: {crc:08x}") == (201, receipt("good", data))
    expect_outcome(before, server.status(), completed=1)
    code, body = server.request("PUT", "/uploads/bad", data, f"x-crc32: {crc ^ 1:08x}")
    assert (code, body) == (422, b"checksum mismatch\n"), (code, body)
    expect_outcome(before, server.status(), completed=1, aborted=1, reason="destination")


def check_buffered(server, rng):
    before = server.status()
    data = rng.randbytes(9 * 1024)
    assert server.request("POST", "/checksum", data) == (200, receipt(None, data))
    with server.connect() as sock:
        sock.sendall(head("POST", "/checksum", f"Content-Length: {BUFFERED}"))
        assert read_response(sock)[0] == 413
    expect_outcome(before, server.status())


def check_cancel(server, rng):
    # A plain TCP half-close truncates the body; a reset cancels the request.
    cases = ((True, "disconnected"),) if server.tls else ((False, "invalid_body"), (True, "disconnected"))
    for reset, reason in cases:
        before = server.status()
        sock = server.connect()
        sock.sendall(head("PUT", "/uploads/cancel", "Content-Length: 100000") + rng.randbytes(1000))
        server.wait(lambda s: s.active.get("cancel") == 1000)
        if reset:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sock.close()
        else:
            sock.shutdown(socket.SHUT_WR)
            assert read_response(sock)[0] == 400
            sock.close()
        after = server.wait(lambda s: "cancel" not in s.active)
        expect_outcome(before, after, aborted=1, reason=reason)


def check_capacity(server, rng):
    before = server.status()
    data = [rng.randbytes(10) for _ in range(SLOTS + 1)]
    with ExitStack() as stack:
        held = []
        for i in range(SLOTS):
            sock = stack.enter_context(server.connect())
            sock.sendall(head("PUT", f"/uploads/held{i}", "Content-Length: 10"))
            held.append(sock)
        server.wait(lambda s: len(s.active) == SLOTS)
        # Upload slots, not listener connections, are exhausted.
        code, body = server.request("PUT", "/uploads/extra", data[SLOTS])
        assert (code, body) == (503, b"upload capacity exhausted"), (code, body)
        held[0].sendall(data[0])
        assert read_response(held[0]) == (201, receipt("held0", data[0]))
        assert server.request("PUT", "/uploads/extra", data[SLOTS]) == (201, receipt("extra", data[SLOTS]))
        for i, sock in enumerate(held[1:], 1):
            sock.sendall(data[i])
            assert read_response(sock) == (201, receipt(f"held{i}", data[i]))
    expect_outcome(before, server.status(), completed=SLOTS + 1)


class H2:
    def __init__(self, sock):
        self.sock = sock
        self.conn = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.responses = {}
        self.flush()

    def flush(self):
        self.sock.sendall(self.conn.data_to_send())

    def pump(self):
        data = self.sock.recv(65536)
        assert data, "HTTP/2 connection closed"
        for event in self.conn.receive_data(data):
            if isinstance(event, ResponseReceived):
                self.responses[event.stream_id]["status"] = int(dict(event.headers)[":status"])
            elif isinstance(event, DataReceived):
                self.responses[event.stream_id]["body"] += event.data
                self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (StreamEnded, StreamReset)):
                self.responses[event.stream_id]["done"] = True
        self.flush()

    def start(self, method, path, *fields, end=False):
        sid = self.conn.get_next_available_stream_id()
        self.responses[sid] = {"status": None, "body": b"", "done": False}
        self.conn.send_headers(sid, [(":method", method), (":scheme", "https"), (":authority", "localhost"),
                                     (":path", path), *fields], end_stream=end)
        self.flush()
        return sid

    def send(self, sid, data, end=False):
        try:
            while data and not self.responses[sid]["done"]:
                n = min(len(data), self.conn.local_flow_control_window(sid), self.conn.max_outbound_frame_size)
                if n <= 0:
                    self.pump()
                    continue
                self.conn.send_data(sid, data[:n])
                data = data[n:]
                self.flush()
            if end:
                self.conn.end_stream(sid)
                self.flush()
        except StreamClosedError:
            pass

    def result(self, sid):
        while not self.responses[sid]["done"]:
            self.pump()
        return self.responses[sid]["status"], self.responses[sid]["body"]


def check_http2(server, rng):
    before = server.status()
    with server.connect("h2") as sock:
        h2 = H2(sock)
        # Sent before the server's SETTINGS shrink the initial stream window below what is in flight.
        data = rng.randbytes(127997)
        sid = h2.start("PUT", "/uploads/h2-first")
        h2.send(sid, data, end=True)
        assert h2.result(sid) == (201, receipt("h2-first", data))
        after = server.status()
        assert not after.active, after
        expect_outcome(before, after, completed=1)

        stalled = h2.start("PUT", "/uploads/h2-stalled")
        h2.send(stalled, rng.randbytes(3000))
        server.wait(lambda s: s.active.get("h2-stalled") == 3000)

        code, body = h2.result(h2.start("GET", "/uploads", end=True))
        assert code == 200 and parse_status(body).active == {"h2-stalled": 3000}, (code, body)

        data = rng.randbytes(H2_BUFFERED)
        sid = h2.start("POST", "/checksum", ("content-length", str(len(data))))
        h2.send(sid, data, end=True)
        assert h2.result(sid) == (200, receipt(None, data))
        # Buffered HTTP/2 routes report overflow at END_STREAM.
        over = rng.randbytes(9 * 1024)
        sid = h2.start("POST", "/checksum", ("content-length", str(len(over))))
        h2.send(sid, over, end=True)
        assert h2.result(sid)[0] == 413
        sid = h2.start("POST", "/checksum")
        h2.send(sid, data + b"x", end=True)
        assert h2.result(sid)[0] == 413

        data = rng.randbytes(3 * BUFFERED)
        sid = h2.start("PUT", "/uploads/h2-full")
        h2.send(sid, data, end=True)
        assert h2.result(sid) == (201, receipt("h2-full", data))

        assert h2.result(h2.start("PUT", "/uploads/h2-declared", ("content-length", str(CAP + 1))))[0] == 413
        expect_outcome(before, server.status(), completed=2)

        sid = h2.start("PUT", "/uploads/h2-over")
        h2.send(sid, rng.randbytes(CAP + 1), end=True)
        assert h2.result(sid)[0] == 413
        after = server.status()
        assert after.active == {"h2-stalled": 3000}, after
        expect_outcome(before, after, completed=2, aborted=1, reason="too_large")

        h2.conn.reset_stream(stalled, ErrorCodes.CANCEL)
        h2.flush()
        after = server.wait(lambda s: not s.active)
        expect_outcome(before, after, completed=2, aborted=2, reason="disconnected")

        code, body = h2.result(h2.start("GET", "/uploads", end=True))
        assert (code, parse_status(body)) == (200, after), (code, body)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    for tls in (False, True):
        transport = "TLS" if tls else "TCP"
        with ExitStack() as stack:
            server = Server(stack, args.binary, tls)
            for check in (check_headers_first, check_chunked, check_cap, check_validator,
                          check_buffered, check_cancel, check_capacity):
                check(server, rng)
                print(f"PASS {transport} HTTP/1.1 {check.__name__[6:]}", flush=True)
            if tls:
                check_http2(server, rng)
                print("PASS TLS HTTP/2 multiplexed uploads, siblings and cancel", flush=True)
            server.stop()


if __name__ == "__main__":
    main()
