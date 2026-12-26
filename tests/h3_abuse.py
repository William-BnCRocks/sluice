"""Check HTTP/3 requests, protocol errors and limits against a running server."""
import asyncio
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.buffer import encode_uint_var as varint
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, StopSendingReceived, StreamDataReceived, StreamReset
import pylsqpack

NO_ERROR, STREAM_CREATION_ERROR, CLOSED_CRITICAL_STREAM = 0x100, 0x103, 0x104
FRAME_UNEXPECTED, FRAME_ERROR, EXCESSIVE_LOAD, ID_ERROR = 0x105, 0x106, 0x107, 0x108
SETTINGS_ERROR, MISSING_SETTINGS, REQUEST_CANCELLED = 0x109, 0x10A, 0x10C
REQUEST_INCOMPLETE, MESSAGE_ERROR = 0x10D, 0x10E
QPACK_DECOMPRESSION_FAILED, QPACK_ENCODER_STREAM_ERROR, QPACK_DECODER_STREAM_ERROR = 0x200, 0x201, 0x202

# The server gives each connection this long (H3ServerOptions.exchange_timeout_ns).
EXCHANGE_TIMEOUT = 5
SETTINGS = b"\x00\x04\x00"


def frame(kind, payload=b""):
    return varint(kind) + varint(len(payload)) + payload


def literal(name, value):
    """A field line that uses neither table, with names below 2^7 + 7 octets."""
    prefix = bytes([0x20 | len(name)]) if len(name) < 7 else bytes([0x27, len(name) - 7])
    size = len(value)
    if size < 127:
        return prefix + name + bytes([size]) + value
    out, size = b"\x7f", size - 127
    while size >= 128:
        out, size = out + bytes([size % 128 | 128]), size // 128
    return prefix + name + out + bytes([size]) + value


def headers(*extra, base=((b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                          (b":path", b"/healthz"))):
    return frame(1, b"\x00\x00" + b"".join(literal(*field) for field in (*base, *extra)))


GET = headers()


class Raw(QuicConnectionProtocol):
    """Writes stream octets as given and records how the server reacts."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.streams, self.resets, self.stops = {}, {}, {}
        self.closed = None
        self.changed = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            self.streams[event.stream_id] = self.streams.get(event.stream_id, b"") + event.data
        elif isinstance(event, StreamReset):
            self.resets[event.stream_id] = event.error_code
        elif isinstance(event, StopSendingReceived):
            self.stops[event.stream_id] = event.error_code
        elif isinstance(event, ConnectionTerminated):
            self.closed = event.error_code
        self.changed.set()

    def write(self, stream, data, end=False):
        self._quic.send_stream_data(stream, data, end)
        self.transmit()

    async def until(self, check, timeout, context):
        deadline = time.monotonic() + timeout
        while not check():
            self.changed.clear()
            left = deadline - time.monotonic()
            assert left > 0, (context, self.closed, self.resets, self.stops, self.streams)
            try:
                await asyncio.wait_for(self.changed.wait(), left)
            except asyncio.TimeoutError:
                pass


class DynamicH3(H3Connection):
    """Offers a dynamic QPACK table, which aioquic no longer does by itself."""

    def _init_connection(self):
        self._max_table_capacity, self._blocked_streams = 4096, 16
        self._decoder = pylsqpack.Decoder(4096, 16)
        super()._init_connection()


class Http(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = DynamicH3(self._quic)
        self.fields, self.body = [], b""
        self.finished = asyncio.get_running_loop().create_future()

    def quic_event_received(self, event):
        for received in self.http.handle_event(event):
            if isinstance(received, HeadersReceived):
                self.fields += received.headers
            elif isinstance(received, DataReceived):
                self.body += received.data
            if getattr(received, "stream_ended", False) and not self.finished.done():
                self.finished.set_result(None)


async def exchange(target, method=b"GET", path=b"/healthz", body=(), trailers=None, fields=()):
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Http) as client:
        stream = client._quic.get_next_available_stream_id()
        client.http.send_headers(stream, [(b":method", method), (b":scheme", b"https"), (b":authority", b"localhost"),
                                          (b":path", path), *fields], end_stream=not body and trailers is None)
        for index, part in enumerate(body):
            client.http.send_data(stream, part, end_stream=trailers is None and index == len(body) - 1)
            client.transmit()
        if trailers is not None:
            client.http.send_headers(stream, trailers, end_stream=True)
        client.transmit()
        await asyncio.wait_for(client.finished, 4)
        settings = client.http.received_settings
        assert settings == {6: 65536} and client.http.sent_settings[1] == 4096, settings
        return dict(client.fields)[b":status"], client.body


async def raw(target, inputs, check, timeout=3):
    """Sends each (stream, octets, end) and waits for `check`. Streams count from
    zero per direction, so `c0` is the first request and `u0` a first unidirectional stream."""
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        ids = {}
        for name, data, end in inputs:
            if name not in ids:
                ids[name] = client._quic.get_next_available_stream_id(is_unidirectional=name[0] == "u")
            client.write(ids[name], data, end)
        await client.until(lambda: check(client), timeout, inputs[-1][:2])
        # Leaving this block also closes the connection, from our side.
        client.closed_by_server = client.closed
        return client


async def expect_close(target, code, *inputs):
    client = await raw(target, inputs, lambda client: client.closed is not None)
    assert client.closed_by_server == code, (inputs[-1][:2], hex(client.closed_by_server), hex(code))


async def expect_reset(target, code, *inputs):
    client = await raw(target, inputs, lambda client: 0 in client.resets)
    assert client.resets == {0: code} and client.closed_by_server is None, (inputs[-1], client.resets, client.closed_by_server)


async def requests(target):
    reference = await exchange(target)
    assert reference[0] == b"200" and reference[1], reference
    # /healthz allows only GET. A HEAD response has no body even so.
    assert await exchange(target, b"HEAD") == (b"405", b"")
    # Fields that the server's table cannot hold, sent twice so that an encoder
    # with a dynamic table would refer to it.
    fields = [(b"x-custom-field", b"a value worth a table entry")] * 2 + [(b"cookie", b"a=b")] * 2
    assert await exchange(target, fields=fields) == reference
    # Bodies up to the stream window, with and without trailers.
    for size in (0, 1, 1000, 100_000, 200_000):
        parts = [b"p" * min(3000, size - at) for at in range(0, size, 3000)] or [b""]
        for trailers in (None, [(b"x-sum", b"1")]):
            status, _ = await exchange(target, b"POST", body=parts, trailers=trailers,
                                       fields=[(b"content-length", str(size).encode())])
            assert status == b"405", (size, status)
    # Responses are followed by GOAWAY, since a connection serves one request.
    client = await raw(target, [("u0", SETTINGS, False), ("c0", GET, True)],
                       lambda client: client.streams.get(3, b"").endswith(frame(7, b"\x04")) and 0 in client.streams)
    assert client.streams[7] == b"\x02" and client.streams[11] == b"\x03", client.streams
    # The request may arrive one octet at a time, with frames to ignore around it.
    octets = frame(0x21, b"reserved") + GET + frame(0x1F * 5 + 0x21)
    inputs = [("u0", SETTINGS[:1], False), ("u1", b"\x40", False), ("u1", b"\x54push", False), ("u0", SETTINGS[1:], False),
              *(("c0", octets[at:at + 1], at == len(octets) - 1) for at in range(len(octets)))]
    client = await raw(target, inputs, lambda client: client.streams.get(0, b"").endswith(b"\x00\x02ok"))
    assert client.closed_by_server is None
    # Octets that the server throws away return their flow control credit.
    client = await raw(target, [("c0", GET + frame(0x21, b"x" * 400_000), True)],
                       lambda client: client.streams.get(0, b"").endswith(b"\x00\x02ok"))
    assert client.closed_by_server is None


async def errors(target):
    cases = [
        (FRAME_UNEXPECTED, ("c0", frame(0, b"x"), False)),
        (FRAME_UNEXPECTED, ("c0", frame(4), False)),
        (FRAME_UNEXPECTED, ("c0", GET + frame(5, b"\x00\x00\x00"), False)),
        (FRAME_UNEXPECTED, ("c0", GET + frame(6), False)),
        (FRAME_UNEXPECTED, ("c0", GET + headers(base=((b"a", b"b"),)) + frame(0, b"x"), False)),
        (FRAME_ERROR, ("c0", GET + b"\x00\x05ab", True)),
        # Whatever refers to a dynamic table that does not exist.
        (QPACK_DECOMPRESSION_FAILED, ("c0", frame(1, b"\x03\x81\x10\x11"), False)),
        (QPACK_DECOMPRESSION_FAILED, ("c0", frame(1, b"\x00\x00\x80"), False)),
        (QPACK_DECOMPRESSION_FAILED, ("c0", frame(1, b"\x00\x00\xff\x24"), False)),
        (QPACK_ENCODER_STREAM_ERROR, ("u0", b"\x02\x3f\xbd\x01", False)),
        (QPACK_DECODER_STREAM_ERROR, ("u0", b"\x03\x80", False)),
        (MISSING_SETTINGS, ("u0", b"\x00" + frame(7, b"\x00"), False)),
        (FRAME_UNEXPECTED, ("u0", SETTINGS + frame(4), False)),
        (SETTINGS_ERROR, ("u0", b"\x00" + frame(4, b"\x02\x00"), False)),
        (SETTINGS_ERROR, ("u0", b"\x00" + frame(4, b"\x06\x01\x06\x01"), False)),
        (ID_ERROR, ("u0", SETTINGS + frame(13, b"\x05") + frame(13, b"\x04"), False)),
        (ID_ERROR, ("u0", SETTINGS + frame(3, b"\x00"), False)),
        (STREAM_CREATION_ERROR, ("u0", b"\x01\x00", False)),
        (CLOSED_CRITICAL_STREAM, ("u0", SETTINGS, True)),
    ]
    for code, given in cases:
        await expect_close(target, code, given)
    await expect_close(target, STREAM_CREATION_ERROR, ("u0", SETTINGS, False), ("u1", SETTINGS, False))

    # These cost one request, not the connection.
    get = ((b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"), (b":path", b"/healthz"))
    for code, given in [
        (REQUEST_INCOMPLETE, b""),
        (MESSAGE_ERROR, headers(base=get[:3])),
        (MESSAGE_ERROR, headers((b"Upper", b"x"))),
        (MESSAGE_ERROR, headers((b"connection", b"close"))),
        (MESSAGE_ERROR, headers((b"content-length", b"3")) + frame(0, b"ab")),
        (MESSAGE_ERROR, headers((b"content-length", b"3")) + frame(0, b"abcd")),
    ]:
        await expect_reset(target, code, ("c0", given, True))
    # A request that the client gives up is over for the server too.
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        stream = client._quic.get_next_available_stream_id()
        client.write(stream, GET[:-3])
        await client.ping()
        client._quic.reset_stream(stream, REQUEST_CANCELLED)
        client.transmit()
        await client.until(lambda: stream in client.resets, 3, "reset")
        assert client.resets == {stream: REQUEST_CANCELLED} and client.closed is None, client.resets


async def limits(target):
    # A field section over the limit is refused by its announced length alone.
    for given in (varint(1) + varint(65537), headers(*[(b"a", b"b")] * 300), headers((b"a", b"b" * 17_000))):
        client = await raw(target, [("c0", given, False)], lambda client: 0 in client.stops and 0 in client.streams)
        # The head is one literal: static name 24, ":status", with value 431.
        assert client.stops == {0: NO_ERROR}, client.stops
        assert client.streams[0] == frame(1, b"\x00\x00\x5f\x09\x03431"), client.streams
    # Input without progress: empty and unknown frames, on both kinds of stream,
    # and more data than anybody needs to throw away.
    for given in (
        ("c0", GET + frame(0) * 3000, False),
        ("c0", frame(0x21) * 3000, False),
        ("u0", SETTINGS + frame(0x21) * 3000, False),
        ("u0", SETTINGS + (frame(7, b"\x00") + frame(13, b"\x00")) * 1500, False),
        ("u0", b"\x02" + b"\x20" * 3000, False),
        ("u0", b"\x03" + b"\x40" * 3000, False),
    ):
        await expect_close(target, EXCESSIVE_LOAD, given)
    # Unknown streams are refused one by one, up to the transport's limit.
    client = await raw(target, [(f"u{index}", b"\x21data", False) for index in range(10)],
                       lambda client: len(client.stops) == 10)
    assert set(client.stops.values()) == {STREAM_CREATION_ERROR} and client.closed_by_server is None
    # A body that nobody reads earns no more than the first window.
    config, port = target
    async with connect("127.0.0.1", port, configuration=config, create_protocol=Raw) as client:
        client.write(client._quic.get_next_available_stream_id(), GET + varint(0) + varint(1 << 20) + b"x" * 200_000)
        await asyncio.sleep(0.5)
        window = client._quic._streams[0].max_stream_data_remote
        assert window == 256 * 1024 and client.closed is None, (window, client.closed)


async def stalls(target):
    """Peers that stop inside a frame lose their slot at the deadline, and nobody waits for them."""
    config, port = target
    partial = [GET[:-3], frame(0x21, b"x" * 50)[:-1], GET + b"\x00\x7f\xff", b"\x01"]
    clients = [connect("127.0.0.1", port, configuration=config, create_protocol=Raw) for _ in partial]
    opened = [await client.__aenter__() for client in clients]
    started = time.monotonic()
    for client, data in zip(opened, partial):
        client.write(client._quic.get_next_available_stream_id(), data)
    for _ in range(5):
        assert (await exchange(target))[0] == b"200"
    assert time.monotonic() - started < EXCHANGE_TIMEOUT / 2, "a stalled peer delayed the others"
    await asyncio.sleep(EXCHANGE_TIMEOUT + 0.5 - (time.monotonic() - started))
    # The server has forgotten the connections, so completing a request is too late.
    for client in opened:
        client.write(0, b"late", True)
    await asyncio.sleep(0.5)
    assert all(0 not in client.streams for client in opened), [client.streams for client in opened]
    for client in opened:
        client._quic.close()
        client.transmit()
        client._transport.close()


def main(binary):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with TemporaryDirectory() as tmp:
        proc = subprocess.Popen([binary, "--port", str(port), "--h3-max", "1000000"], cwd=tmp)
        try:
            for _ in range(300):
                assert proc.poll() is None, proc.returncode
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost",
                                       verify_mode=ssl.CERT_NONE, idle_timeout=30)
            target = (config, port)
            for check in (requests, errors, limits, stalls):
                started = time.monotonic()
                asyncio.run(check(target))
                asyncio.run(requests(target))
                assert proc.poll() is None, proc.returncode
                print(f"{check.__name__}: ok in {time.monotonic() - started:.1f} s", flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        assert proc.returncode in (0, -15), proc.returncode


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
