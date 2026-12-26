"""Known HTTP/2 denial-of-service patterns against the TLS listener.

Each attack must cost the attacker its connection or its streams, and nothing
else: a request on a fresh connection still succeeds, and the server's memory
stays bounded. With --h2spec PATH the conformance suite runs too.

Run with a server built with HTTP/2. Standard library only.
"""
import argparse
from contextlib import closing
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

IP = "127.0.0.1"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, _, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
PROTOCOL_ERROR, ENHANCE_YOUR_CALM = 1, 11
END_STREAM, ACK, END_HEADERS = 1, 1, 4
# Indexed :scheme https, literal :authority "a", literal :path /healthz.
TARGET = b"\x87\x01\x01a\x04\x08/healthz"
GET, POST = b"\x82" + TARGET, b"\x83" + TARGET
RSS_GROWTH_MAX = 64 * 1024 * 1024
# h2spec wants a connection error for a request on a lower stream than an
# earlier one. The server ignores it: after its own RST_STREAM such a frame can
# be a race.
H2SPEC_EXPECTED = ["Sends stream identifier that is numerically smaller than previous"]


def frame(kind, flags=0, stream=0, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(representation, value):
    """An HPACK field named x whose value has at least 255 octets."""
    rest = len(value) - 127
    return bytes([representation, 1]) + b"x\x7f" + bytes([rest & 0x7f | 0x80, rest >> 7]) + value


def word(kind, stream, value):
    return frame(kind, 0, stream, struct.pack(">I", value))


class Connection:
    """Sends octets as given and collects the frames that come back."""

    def __init__(self, port, settings=b""):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        self.sock = ctx.wrap_socket(socket.create_connection((IP, port), timeout=10))
        assert self.sock.selected_alpn_protocol() == "h2"
        self.pending = b""
        self.sock.sendall(PREFACE + frame(SETTINGS, 0, 0, settings) + frame(SETTINGS, ACK))

    def close(self):
        self.sock.close()

    def attack(self, data):
        """The server may hang up before it has read everything."""
        try:
            self.sock.sendall(data)
        except (ConnectionError, ssl.SSLError):
            pass

    def frames(self, seconds=10):
        """Yields (type, flags, stream, payload) until the server closes."""
        deadline = time.monotonic() + seconds
        while True:
            while len(self.pending) < 9 or len(self.pending) < 9 + int.from_bytes(self.pending[:3], "big"):
                self.sock.settimeout(max(0.01, deadline - time.monotonic()))
                try:
                    data = self.sock.recv(65536)
                except TimeoutError:
                    raise AssertionError("the server neither answered nor closed") from None
                except (ConnectionError, ssl.SSLError):
                    return
                if not data:
                    return
                self.pending += data
            end = 9 + int.from_bytes(self.pending[:3], "big")
            head, payload, self.pending = self.pending[:9], self.pending[9:end], self.pending[end:]
            yield head[3], head[4], int.from_bytes(head[5:], "big") & 0x7fffffff, payload

    def wait_for(self, kind, stream=0):
        for item in self.frames():
            assert item[0] != GOAWAY or kind == GOAWAY, item
            if item[0] == kind and item[2] == stream:
                return item
        raise AssertionError("closed before frame type %d on stream %d" % (kind, stream))

    def expect_goaway(self, *codes, required=True):
        """The connection ends with one of these errors. A GOAWAY can be lost
        when the server hangs up on octets that it has not read."""
        seen = [struct.unpack(">I", payload[4:8])[0] for kind, _, _, payload in self.frames() if kind == GOAWAY]
        assert seen[-1] in codes if seen else not required, "GOAWAY codes %s, expected %s" % (seen, codes)


def healthy(port):
    with closing(Connection(port)) as connection:
        connection.sock.sendall(frame(HEADERS, END_HEADERS | END_STREAM, 1, GET))
        head = connection.wait_for(HEADERS, 1)
        assert head[3][:1] == b"\x88", head  # :status 200
        assert connection.wait_for(DATA, 1)[3] == b"ok"


def rapid_reset(port):
    """CVE-2023-44487: requests that the client cancels at once."""
    with closing(Connection(port)) as connection:
        connection.attack(b"".join(
            frame(HEADERS, END_HEADERS | END_STREAM, stream, GET) + word(RST_STREAM, stream, 8)
            for stream in range(1, 401, 2)))
        connection.expect_goaway(ENHANCE_YOUR_CALM)
    # Abandoned uploads have a tighter limit, which hangs up at once.
    with closing(Connection(port)) as connection:
        connection.attack(b"".join(
            frame(HEADERS, END_HEADERS, stream, POST) + word(RST_STREAM, stream, 8) for stream in range(1, 401, 2)))
        for _ in connection.frames():
            pass


def made_you_reset(port):
    """CVE-2025-8671: the client makes the server cancel, within its limit of open streams."""
    with closing(Connection(port)) as connection:
        for stream in range(1, 401, 2):
            connection.attack(frame(HEADERS, END_HEADERS | END_STREAM, stream, GET + b"\x00\x01X\x01v"))
            for kind, _, reset, payload in connection.frames():
                if kind == GOAWAY:
                    assert payload[7] == ENHANCE_YOUR_CALM and stream > 90, (stream, payload)
                    return
                if kind == RST_STREAM and reset == stream:
                    break
        raise AssertionError("200 provoked resets were tolerated")


def continuation_flood(port):
    """CVE-2024-27316: a field section that never ends."""
    for payload in b"", literal(0, b"a" * 16000):
        with closing(Connection(port)) as connection:
            connection.attack(frame(HEADERS, END_STREAM, 1, GET) + frame(CONTINUATION, 0, 1, payload) * 200)
            connection.expect_goaway(PROTOCOL_ERROR, ENHANCE_YOUR_CALM)


def field_bomb(port):
    """One octet per copy of a 4 KB table entry, 590 MB in the largest section
    that is accepted. Refused, but the stream only."""
    with closing(Connection(port)) as connection:
        entry = literal(0x40, b"v" * 3900)
        first = GET + entry
        connection.sock.sendall(frame(HEADERS, END_STREAM, 1, first + b"\xbe" * (16384 - len(first))))
        for index in range(8):
            connection.sock.sendall(frame(CONTINUATION, END_HEADERS if index == 7 else 0, 1, b"\xbe" * 16384))
        for kind, _, stream, payload in connection.frames():
            assert kind != GOAWAY, payload
            if stream == 1 and kind in (HEADERS, RST_STREAM):
                assert kind == RST_STREAM or b"431" in payload or b"\x08\x82\x68\x01" not in payload, payload
                assert payload[:1] != b"\x88", payload
                break
        # The compression state is still in step.
        connection.sock.sendall(frame(HEADERS, END_HEADERS | END_STREAM, 3, GET))
        assert connection.wait_for(HEADERS, 3)[3][:1] == b"\x88"


def cheap_frames(port):
    """Frames that cost work and make no progress."""
    opened = frame(HEADERS, END_HEADERS, 1, POST)
    for item in (
        frame(PING, 0, 0, b"12345678"),
        frame(SETTINGS),
        frame(PRIORITY, 0, 1, b"\0\0\0\0\1"),
        word(WINDOW_UPDATE, 0, 1),
        frame(DATA, 0, 1),
        frame(0xBB, 0, 0),
    ):
        with closing(Connection(port)) as connection:
            connection.attack(opened + item * 30_000)
            connection.expect_goaway(ENHANCE_YOUR_CALM, required=False)


def unread_replies(port):
    """A client that asks for replies and never reads them."""
    with closing(Connection(port)) as connection:
        connection.sock.settimeout(5)
        connection.attack(frame(PING, 0, 0, b"12345678") * 200_000)


def closed_window(port):
    """Responses that the client never lets out hold no more than their streams."""
    connections = [Connection(port, struct.pack(">HI", 4, 0)) for _ in range(20)]
    try:
        for connection in connections:
            connection.sock.sendall(b"".join(
                frame(HEADERS, END_HEADERS | END_STREAM, stream, GET) for stream in range(1, 17, 2)))
        for connection in connections:
            assert connection.wait_for(HEADERS, 1)[3][:1] == b"\x88"
        healthy(port)
        # Opening the window releases the body.
        connections[0].sock.sendall(word(WINDOW_UPDATE, 1, 100))
        assert connections[0].wait_for(DATA, 1)[3] == b"ok"
    finally:
        for connection in connections:
            connection.close()


def rss(pid):
    status = Path("/proc/%d/status" % pid)
    return int(re.search(r"VmRSS:\s+(\d+)", status.read_text())[1]) * 1024 if status.exists() else 0


def h2spec(path, port):
    run = subprocess.run([path, "-h", IP, "-p", str(port), "-t", "-k", "-S", "-P", "/healthz", "-o", "2"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=400)
    text = run.stdout.replace("\r", "\n")
    failed = sorted(set(re.findall(r"\u00d7 \d+: (.*)", text)))
    summary = re.search(r"(\d+) tests, (\d+) passed.*", text)
    assert summary and int(summary[2]) > 100, text[-2000:]
    print("h2spec:", summary[0])
    assert failed == H2SPEC_EXPECTED, failed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("server")
    parser.add_argument("--h2spec", help="path to the h2spec program")
    options = parser.parse_args()
    with socket.socket() as sock:
        sock.bind((IP, 0))
        port = sock.getsockname()[1]
    # h2spec speaks no TLS 1.3.
    floor = "1.2" if options.h2spec else "1.3"
    server = subprocess.Popen([options.server, "--port", str(port), "--tls-min-version", floor],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = []
    ready = threading.Event()

    def collect():
        for line in server.stdout:
            log.append(line.decode(errors="replace"))
            if b"listening on" in line:
                ready.set()

    threading.Thread(target=collect, daemon=True).start()
    try:
        assert ready.wait(10), "".join(log)
        healthy(port)
        before = rss(server.pid)
        for attack in (rapid_reset, made_you_reset, continuation_flood, field_bomb,
                       cheap_frames, unread_replies, closed_window):
            started = time.monotonic()
            attack(port)
            healthy(port)
            print("%s: ok, %.1f s, memory %+d KiB" % (
                attack.__name__, time.monotonic() - started, (rss(server.pid) - before) // 1024))
        assert rss(server.pid) - before < RSS_GROWTH_MAX
        if options.h2spec:
            h2spec(options.h2spec, port)
            healthy(port)
        assert server.poll() is None
    except BaseException:
        sys.stderr.write("".join(log[-40:]))
        raise
    finally:
        server.terminate()
        server.wait(10)


if __name__ == "__main__":
    main()
