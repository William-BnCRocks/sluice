"""Linux loopback tests for raw, server-first TLS streams.

Run python3 tests/tls_stream.py <fixture> [--rounds N]. Requires openssl.
The test owns both ends of each relay. No origin worker can accidentally
consume a premature connection, a prefixed command or a duplicate reply.
"""
import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from tls_min_version import issue


IP = "127.0.0.1"
POP = "pop.example.test"
SMTP = "smtp.example.test"
TLS12 = ssl.TLSVersion.TLSv1_2
TLS13 = ssl.TLSVersion.TLSv1_3
TIMEOUT = 4


def listener(stack, *, listening=True, ipv6=False):
    sock = stack.enter_context(socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET))
    sock.settimeout(TIMEOUT)
    sock.bind(("::1" if ipv6 else IP, 0))
    if listening:
        sock.listen(32)
    return sock


def context(version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Compare the exact DER leaf ourselves. Negative probes must fail at
    # the server, even if a default certificate would satisfy this client.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = version
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    return ctx


def expect(sock, data):
    offset = 0
    while offset < len(data):
        part = sock.recv(len(data) - offset)
        assert part and part == data[offset:offset + len(part)], (offset, data[offset:offset + 48], part[:48])
        offset += len(part)


def eof(sock):
    try:
        extra = sock.recv(1)
    except (ConnectionResetError, ssl.SSLEOFError):
        return
    if isinstance(sock, ssl.SSLSocket):
        raise AssertionError(("expected an interrupted TLS connection", extra))
    assert extra == b"", extra


def quiet(*sockets, timeout=0):
    ready, _, _ = select.select(sockets, [], [], timeout)
    assert not ready, ("unexpected traffic", ready)


def finish(client, peer):
    peer.shutdown(socket.SHUT_WR)
    with client.unwrap() as raw:
        assert peer.recv(1) == b""
        assert raw.recv(1) == b""


@dataclass
class Endpoint:
    port: int
    host: str
    leaf: bytes
    origin: socket.socket

    def connect(self, *, small_window=False):
        sock = socket.socket(self.origin.family)
        try:
            if small_window:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(TIMEOUT)
            sock.connect((self.origin.getsockname()[0], self.port))
            return sock
        except BaseException:
            sock.close()
            raise

    def client(self, version=TLS13, *, small_window=False):
        with self.connect(small_window=small_window) as raw:
            tls = context(version).wrap_socket(raw, server_hostname=self.host, suppress_ragged_eofs=False)
        self.verify(tls, version)
        return tls

    def verify(self, tls, version):
        assert tls.version() == {TLS12: "TLSv1.2", TLS13: "TLSv1.3"}[version]
        assert tls.getpeercert(binary_form=True) == self.leaf, self.host
        assert tls.selected_alpn_protocol() is None, "opaque stream negotiated HTTP"

    def reject(self, host, version=TLS13):
        with self.connect() as raw:
            try:
                with context(version).wrap_socket(raw, server_hostname=host):
                    raise AssertionError(("unexpected handshake", self.host, host, version))
            except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                pass
        quiet(self.origin)

    def accept(self):
        peer, address = self.origin.accept()
        peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        peer.settimeout(TIMEOUT)
        assert address[0] == self.origin.getsockname()[0], address
        return peer

    @contextmanager
    def session(self, version=TLS13, *, small_window=False):
        with self.client(version, small_window=small_window) as client, self.accept() as peer:
            self.greet(client, peer)
            yield client, peer

    def greet(self, client, peer):
        # Both greetings must arrive before any application write by the client.
        greeting = b"+OK ready\r\n" if self.host == POP else b"220 ready\r\n"
        quiet(peer)
        peer.sendall(greeting)
        expect(client, greeting)

    @contextmanager
    def orderly(self, version=TLS13):
        with self.session(version) as pair:
            yield pair
            finish(*pair)


def exchange(client, peer, command=b"NOOP", reply=b"+OK"):
    # Wait for each fragment independently, forcing the relay to forward
    # partial lines. Compare from byte zero to catch HTTP and PROXY prefixes.
    for part in (command[:1], command[1:], b"\r", b"\n"):
        client.sendall(part)
        expect(peer, part)
    for part in (reply, b" done\r", b"\n"):
        peer.sendall(part)
        expect(client, part)


@contextmanager
def queued_hello(pop):
    with pop.connect() as raw, context(TLS13).wrap_socket(
            raw, server_hostname=pop.host, do_handshake_on_connect=False, suppress_ragged_eofs=False) as client:
        client.setblocking(False)
        try:
            client.do_handshake()
        except ssl.SSLWantReadError:
            pass
        else:
            raise AssertionError("paused listener completed TLS")
        client.settimeout(TIMEOUT)
        yield client


def check_paused(server):
    # With no competing acceptor, a bad stamp must leave a real ClientHello
    # queued. Finish that same connection after activation.
    server.command(b"x", "stale")
    pop = server.pop
    with queued_hello(pop) as client:
        server.step_paused()
        quiet(client, pop.origin, server.smtp.origin)
        assert sockets(server.proc.pid) == server.listeners, "paused listener accepted TCP"
        server.activate()
        client.do_handshake()
        pop.verify(client, TLS13)
        with pop.accept() as peer:
            pop.greet(client, peer)
    server.settled()


def bio_handshake(endpoint, wire, version):
    """Leave record boundaries and the TCP write half under test control."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context(version).wrap_bio(incoming, outgoing, server_hostname=endpoint.host)

    def receive():
        packet = wire.recv(32768)
        assert packet, "premature TCP EOF"
        incoming.write(packet)

    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            wire.sendall(outgoing.read())
            receive()
    assert tls.getpeercert(binary_form=True) == endpoint.leaf
    if version == TLS13:
        assert outgoing.pending, "client Finished already sent"
        quiet(endpoint.origin, timeout=.1)
    wire.sendall(outgoing.read())
    return tls, incoming, outgoing, receive


def bio_expect(tls, receive, data):
    while data:
        try:
            part = tls.read(len(data))
        except ssl.SSLWantReadError:
            receive()
            continue
        assert part and data.startswith(part), (part, data[:48])
        data = data[len(part):]


def bio_unwrap(tls, receive):
    while True:
        try:
            return tls.unwrap()
        except ssl.SSLWantReadError:
            receive()


def bio_send_close(wire, tls, outgoing):
    """Send the pending upload and close_notify in one write."""
    try:
        tls.unwrap()
    except ssl.SSLWantReadError:
        pass
    else:
        raise AssertionError("server closed before the last reply")
    wire.sendall(outgoing.read())


def check_handshake_and_fin(endpoint):
    """A burst larger than one step must drain without another socket wake."""
    with endpoint.connect() as wire:
        tls, _, outgoing, receive = bio_handshake(endpoint, wire, TLS13)
        with endpoint.accept() as peer:
            peer.sendall(b"+OK ready\r\n")
            bio_expect(tls, receive, b"+OK ready\r\n")
            # Coalesce 513 records and close_notify in a single TCP write.
            # No FIN or later input will wake a stalled decrypt loop.
            request = bytes(range(256)) * 2 + b"!"
            for byte in request:
                assert tls.write(bytes([byte])) == 1
            bio_send_close(wire, tls, outgoing)
            expect(peer, request)
            assert peer.recv(1) == b"", "close_notify must half-close the origin write side"
            reply = bytes(range(100)) * 1000 + b"bye"
            peer.sendall(reply)
            peer.shutdown(socket.SHUT_WR)
            bio_expect(tls, receive, reply)
            bio_unwrap(tls, receive)


def check_client_close(endpoint):
    """TLS 1.2 answers close_notify while the origin stays open. TLS 1.3 still replies."""
    for version in (TLS12, TLS13):
        with endpoint.connect() as wire:
            tls, incoming, outgoing, receive = bio_handshake(endpoint, wire, version)
            with endpoint.accept() as peer:
                peer.sendall(b"220 ready\r\n")
                bio_expect(tls, receive, b"220 ready\r\n")
                # More than the relay buffers hold, coalesced with close_notify.
                upload = bytes(range(256)) * 192 + bytes([version & 0xff])
                assert tls.write(upload) == len(upload)
                bio_send_close(wire, tls, outgoing)
                if version == TLS12:
                    # The origin has read nothing and stays open.
                    bio_unwrap(tls, receive)
                expect(peer, upload)
                assert peer.recv(1) == b"", "close_notify must half-close the origin write side"
                if version == TLS12:
                    peer.sendall(b"late")
                    assert not incoming.pending, "buffered data after close_notify"
                    assert wire.recv(1) == b"", "response continued after close_notify"
                else:
                    peer.sendall(b"221 bye\r\n")
                    peer.shutdown(socket.SHUT_WR)
                    bio_expect(tls, receive, b"221 bye\r\n")
                    bio_unwrap(tls, receive)


def check_truncated(endpoint, version):
    """A verified prefix followed by a bare FIN cannot commit a request."""
    for partial_record in (False, True):
        with endpoint.connect() as wire:
            tls, _, outgoing, _ = bio_handshake(endpoint, wire, version)
            with endpoint.accept() as peer:
                assert tls.write(b"prefix") == 6
                wire.sendall(outgoing.read())
                expect(peer, b"prefix")
                if partial_record:
                    assert tls.write(b"tail") == 4
                    wire.sendall(outgoing.read()[:-1])
                wire.shutdown(socket.SHUT_WR)
                try:
                    extra = peer.recv(1)
                except ConnectionResetError:
                    continue
                raise AssertionError(("expected upstream reset on truncated TLS", version, partial_record, extra))


def check_origin_fin(endpoint, version):
    with endpoint.session(version) as (client, peer):
        payload = b"\x00upload-12" if version == TLS12 else b"\x00upload-13"
        client.sendall(payload)
        peer.sendall(b"221 closing\r\n")
        peer.shutdown(socket.SHUT_WR)
        expect(client, b"221 closing\r\n")
        # With ragged EOFs disabled, a bare TCP FIN raises instead.
        assert client.recv(1) == b"", "expected server close_notify"
        if version == TLS13:
            marker = b"\xfftail"
            client.sendall(marker)
            payload += marker
        with client.unwrap() as raw:
            expect(peer, payload)
            assert peer.recv(1) == b""
            assert raw.recv(1) == b""


def check_backpressure(endpoint):
    # Limit the windows before filling the path. A transient short write
    # doesn't prove backpressure. Require sustained non-writability, then
    # verify every byte already accepted and a distinct trailing marker.
    block = bytes(range(256)) * 64

    def payload(index):
        return struct.pack("!I", index) + block[4:]

    with endpoint.session(small_window=True) as (client, peer):
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        peer.setblocking(False)
        sent = 0
        deadline = time.monotonic() + TIMEOUT
        while select.select([], [peer], [], .1)[1]:
            assert sent < 16 * 1024 * 1024 and time.monotonic() < deadline, "reader never applied backpressure"
            index, offset = divmod(sent, len(block))
            try:
                sent += peer.send(payload(index)[offset:])
            except BlockingIOError:
                continue
        assert sent, "origin could not send any data"
        peer.settimeout(TIMEOUT)
        with endpoint.session() as other:
            exchange(*other)
        deadline = time.monotonic() + TIMEOUT
        for offset in range(0, sent, len(block)):
            assert time.monotonic() < deadline, ("stalled after releasing reader", offset, sent)
            expect(client, payload(offset // len(block))[:sent - offset])
        exchange(client, peer, b"\x00\xff\x80", b"end")


# Install the two descriptors in reverse configuration order. Duplicate
# both sources first in case one already occupies the other's destination.
LAUNCH = """
import fcntl, os, sys
fds = [fcntl.fcntl(int(fd), fcntl.F_DUPFD_CLOEXEC, 5) for fd in sys.argv[1:3]]
for dest, fd in enumerate(fds, 3):
    os.dup2(fd, dest, inheritable=True)
for fd in map(int, sys.argv[1:3]):
    if fd > 4:
        os.close(fd)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="2", LISTEN_FDNAMES=sys.argv[3])
os.execv(sys.argv[4], sys.argv[4:])
"""


def sockets(pid):
    found = []
    for path in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(path)
        except FileNotFoundError:
            continue
        if target.startswith("socket:"):
            found.append(target)
    return sorted(found)


@dataclass(frozen=True)
class Counts:
    accepted: int = 0
    completed: int = 0
    tls_failures: int = 0
    client_errors: int = 0
    origin_errors: int = 0
    connect_failures: int = 0
    handshake_timeouts: int = 0
    connect_timeouts: int = 0
    idle_timeouts: int = 0
    shutdown_timeouts: int = 0
    forced_drain: int = 0


class Generation:
    def __init__(self, stack, binary, base, leaves, origins, *, shared=(), wrong_mapping=False,
                 idle_ms=10000, drain_ms=1500):
        ports = [sock.getsockname()[1] for sock in shared] if shared else [0, 0]
        cmd = [binary, *map(str, ports), *(str(s.getsockname()[1]) for s in origins),
               str(idle_ms), str(drain_ms)]
        if origins[0].family == socket.AF_INET6:
            cmd.append("--ipv6")
        fds = tuple(sock.fileno() for sock in reversed(shared))
        if shared:
            names = "pop:smtp" if wrong_mapping else "smtp:pop"
            cmd = [sys.executable, "-c", LAUNCH, *map(str, fds), names, *cmd]
        env = {k: v for k, v in os.environ.items() if not k.startswith("LISTEN_")}
        self.proc = subprocess.Popen(cmd, cwd=base, env=env, pass_fds=fds, bufsize=0,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        stack.callback(self.cleanup)
        self.drain_ms = drain_ms
        if wrong_mapping:
            self.expect_line("rejected InheritedAddressMismatch")
            assert self.proc.wait(timeout=TIMEOUT) == 0
            return
        state, pop, smtp = self.line().split()
        assert state == "prepared" and int(pop) != int(smtp), (state, pop, smtp)
        assert 0 < int(pop) <= 65535 and 0 < int(smtp) <= 65535
        self.pop = Endpoint(int(pop), POP, leaves[0], origins[0])
        self.smtp = Endpoint(int(smtp), SMTP, leaves[1], origins[1])
        self.listeners = sockets(self.proc.pid)
        assert len(self.listeners) == 2, self.listeners
        if shared:
            assert [int(pop), int(smtp)] == ports
            assert self.listeners == sorted(os.readlink(f"/proc/self/fd/{fd}") for fd in fds)

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=TIMEOUT)
        self.proc.stdin.close()
        self.proc.stdout.close()

    def line(self, timeout=TIMEOUT):
        # Single owner, unbuffered pipes. Bound both partial lines and stalls.
        deadline = time.monotonic() + timeout
        line = bytearray()
        while len(line) < 128:
            if not select.select([self.proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                raise AssertionError(("fixture timeout", self.proc.pid, line))
            byte = self.proc.stdout.read(1)
            assert byte, ("fixture exited", self.proc.poll(), line)
            if byte == b"\n":
                return line.decode("ascii")
            line.extend(byte)
        raise AssertionError(("overlong fixture reply", line))

    def expect_line(self, expected, timeout=TIMEOUT):
        line = self.line(timeout)
        assert line == expected, (expected, line)

    def command(self, command, expected):
        self.proc.stdin.write(command)
        self.expect_line(expected)

    def step_paused(self):
        # A stale stamp leaves POP paused. The fixture steps both listeners
        # between the two replies, even with no established sessions.
        self.command(b"xx", "stale")
        self.expect_line("stale")

    @contextmanager
    def hold_smtp(self):
        # The fixture checks for one active SMTP session and no completions.
        self.command(b"h", "held")
        try:
            yield
        finally:
            self.proc.stdin.write(b"g")

    def activate(self):
        self.baseline = len(os.listdir(f"/proc/{self.proc.pid}/fd"))
        self.command(b"a", "active")

    def settled(self):
        deadline = time.monotonic() + TIMEOUT
        while True:
            assert self.proc.poll() is None, self.proc.returncode
            found = sockets(self.proc.pid)
            count = len(os.listdir(f"/proc/{self.proc.pid}/fd"))
            if found == self.listeners and count == self.baseline:
                return
            assert time.monotonic() < deadline, ("leaked descriptors", self.baseline, count, found)
            time.sleep(.01)

    def drain(self):
        self.started = time.monotonic()
        self.command(b"d", "draining")
        deadline = self.started + 1
        while set(sockets(self.proc.pid)).intersection(self.listeners):
            assert time.monotonic() < deadline, "listener retained during drain"
            time.sleep(.005)

    def stopped(self, *, forced=(0, 0), clean=None):
        limit = self.drain_ms / 1000
        deadline = self.started + limit + 1
        results = []
        for i in range(2):
            line = self.line(max(0, deadline - time.monotonic()))
            tag, *values = line.split()
            assert tag == "counts" and len(values) == 11, line
            counts = Counts(*map(int, values))
            results.append(counts)
            assert counts.forced_drain == forced[i], line
            if clean is not None:
                assert counts == Counts(clean[i], clean[i]), (line, clean)
        self.expect_line("stopped", max(0, deadline - time.monotonic()))
        elapsed = time.monotonic() - self.started
        if any(forced):
            assert elapsed >= limit * .75, ("premature drain", elapsed)
        assert elapsed <= limit + 1, ("unbounded drain", elapsed)
        # The child is still alive. Process exit cannot mask leaked sockets.
        assert not sockets(self.proc.pid)
        count = len(os.listdir(f"/proc/{self.proc.pid}/fd"))
        assert count <= self.baseline - len(self.listeners), ("leaked descriptors", self.baseline, count)
        self.proc.stdin.write(b"q")
        assert self.proc.wait(timeout=TIMEOUT) == 0
        return tuple(results)


def check_direct(binary, base, leaves):
    with ExitStack() as stack:
        origins = listener(stack), listener(stack)
        server = Generation(stack, binary, base, leaves, origins, drain_ms=350)
        check_paused(server)
        pop, smtp = server.pop, server.smtp
        for host in (None, "unknown.example.test", "sub." + POP, SMTP):
            pop.reject(host)
        pop.reject(POP, TLS12)
        smtp.reject(POP)
        smtp.reject(None, TLS12)
        quiet(*origins, timeout=.05)
        check_handshake_and_fin(pop)
        check_origin_fin(pop, TLS13)
        check_origin_fin(smtp, TLS12)
        with pop.session() as first, smtp.session(TLS12) as second:
            exchange(*first)
            exchange(*second, b"EHLO test", b"250")
            exchange(*first, b"STAT")
        with smtp.session() as pair:
            exchange(*pair, b"NOOP", b"250")
        server.settled()
        print("PASS TLS floors, exact SNI, handshake gating, server-first streams, record burst and half-close", flush=True)

        check_backpressure(pop)
        with pop.session() as (client, peer):
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            peer.close()
            eof(client)
        with pop.session() as pair:
            exchange(*pair)
        server.settled()
        # Idle expiry is ten seconds away. It cannot satisfy the drain deadline.
        with smtp.session() as (client, peer):
            server.drain()
            server.stopped(forced=(0, 1))
            eof(client)
            eof(peer)
        print("PASS backpressure, reset recovery, bounded drain and descriptor cleanup", flush=True)

    with ExitStack() as stack:
        origins = listener(stack), listener(stack)
        server = Generation(stack, binary, base, leaves, origins, drain_ms=350)
        server.activate()
        check_client_close(server.smtp)
        server.settled()
        server.drain()
        server.stopped(clean=(0, 2))
        print("PASS client-first close_notify by negotiated version", flush=True)


def check_queued_response(binary, base, leaves):
    """Closing with unread response bytes can reset an upload still in flight."""
    with ExitStack() as stack:
        origins = listener(stack), listener(stack)
        origins[1].setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        server = Generation(stack, binary, base, leaves, origins)
        smtp = server.smtp
        with smtp.connect() as wire:
            # Activation runs one step before the next command. Identify the
            # accepted socket before a ClientHello can cause an upstream dial.
            server.activate()
            with server.hold_smtp():
                before_dial = sockets(server.proc.pid)
                assert len(before_dial) == len(server.listeners) + 1, before_dial
            tls, incoming, outgoing, receive = bio_handshake(smtp, wire, TLS12)
            with smtp.accept() as peer:
                peer.sendall(b"220 ready\r\n")
                bio_expect(tls, receive, b"220 ready\r\n")
                # Make both directions readable before the next service step.
                upload = bytes(range(100)) * 150
                with server.hold_smtp():
                    upstream, = set(sockets(server.proc.pid)) - set(before_dial)
                    assert tls.write(upload) == len(upload)
                    bio_send_close(wire, tls, outgoing)
                    peer.sendall(b"250 queued response\r\n")

                # The client must finish before the origin reads or closes.
                bio_unwrap(tls, receive)
                assert not incoming.pending, "buffered data after close_notify"
                assert wire.recv(1) == b"", "response continued after close_notify"
                expect(peer, upload)
                assert peer.recv(1) == b"", "expected FIN after the complete upload"
                with server.hold_smtp():
                    held = sockets(server.proc.pid)
                    assert held == sorted([*server.listeners, upstream]), ("expected pending origin EOF", held)
                    peer.shutdown(socket.SHUT_WR)
                server.settled()
        server.drain()
        server.stopped(clean=(0, 1))
        print("PASS TLS 1.2 client-first close preserves upload with queued response", flush=True)


def check_interruptions(binary, base, leaves, *, ipv6=False):
    with ExitStack() as stack:
        origins = listener(stack, ipv6=ipv6), listener(stack, ipv6=ipv6)
        server = Generation(stack, binary, base, leaves, origins)
        server.activate()
        for endpoint, version in ((server.pop, TLS13), (server.smtp, TLS12)):
            check_truncated(endpoint, version)
            with endpoint.session(version) as (client, peer):
                # An origin can finish sending and then discard the upload.
                # Close with unread data so TCP reports a reset after the FIN.
                peer.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b""
                client.sendall(b"x")
                assert peer.recv(1, socket.MSG_PEEK) == b"x"
                peer.close()
                with client.unwrap():
                    pass
        server.settled()
        server.drain()
        counts = server.stopped()
        assert counts == (Counts(3, tls_failures=2, origin_errors=1),) * 2, counts
        print("PASS TLS truncation and origin reset after FIN recorded separately", flush=True)


def check_inherited_options(binary, base, leaves, *, ipv6=False):
    with ExitStack() as stack:
        shared = listener(stack, ipv6=ipv6), listener(stack, ipv6=ipv6)
        origins = listener(stack, ipv6=ipv6), listener(stack, ipv6=ipv6)
        linger = struct.pack("ii", 1, 2)
        shared[0].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        shared[1].setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 64)
        server = Generation(stack, binary, base, leaves, origins, shared=shared, drain_ms=300)
        server.activate()
        with server.pop.session(small_window=True) as (blocked, peer), server.smtp.session(TLS12) as other:
            peer.sendall(bytes(range(256)) * 2048)
            assert select.select([blocked], [], [], TIMEOUT)[0]
            # The one-byte command fragment is smaller than the shared socket's
            # receive threshold, even after TLS framing. Wait for it before sending more.
            exchange(*other)
            server.drain()
            # Closing a socket with a full send queue must not hold up its sibling.
            counts = server.stopped(forced=(1, 1))
            assert counts == (Counts(1, forced_drain=1),) * 2, counts
            assert shared[0].getsockopt(socket.SOL_SOCKET, socket.SO_LINGER, len(linger)) == linger
            assert shared[1].getsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT) == 64
        print("PASS inherited socket settings preserve short writes and independent drain", flush=True)


def check_expiry(binary, base, leaves):
    with ExitStack() as stack:
        # Reserve the port without listening. No race with a free-port scan.
        origins = listener(stack, listening=False), listener(stack)
        server = Generation(stack, binary, base, leaves, origins, idle_ms=500)
        server.activate()
        with server.pop.client() as client:
            eof(client)
        origins[0].listen(32)
        with server.pop.session() as (client, peer):
            marker = b"NOOP\r\n"
            start = time.monotonic()
            client.sendall(marker)
            expect(peer, marker)
            eof(client)
            eof(peer)
            elapsed = time.monotonic() - start
            assert .3 <= elapsed <= 2, ("idle expiry", elapsed)
        server.settled()
        server.drain()
        counts = server.stopped()
        assert counts == (Counts(2, connect_failures=1, idle_timeouts=1), Counts()), counts
        print("PASS refused origin and idle expiry", flush=True)


def handover(binary, base, leaves, replacement, rotated, *, ipv6=False):
    with ExitStack() as stack:
        shared = listener(stack, ipv6=ipv6), listener(stack, ipv6=ipv6)
        old = listener(stack, ipv6=ipv6), listener(stack, ipv6=ipv6)
        new = listener(stack, ipv6=ipv6), listener(stack, ipv6=ipv6)
        a = Generation(stack, binary, base, leaves, old, shared=shared)
        a.activate()
        with a.pop.orderly() as existing, a.smtp.orderly(TLS12) as existing12:
            Generation(stack, binary, replacement, rotated, new, shared=shared, wrong_mapping=True)
            with a.pop.orderly() as pair:
                exchange(*pair)
            b = Generation(stack, binary, replacement, rotated, new, shared=shared)
            a.command(b"o", "pop paused")
            b.command(b"x", "stale")
            # A failed replacement of one listener leaves both an established
            # session and the other listener accepting on the old generation.
            exchange(*existing, b"NOOP")
            with a.smtp.orderly() as pair:
                exchange(*pair, b"EHLO test", b"250")
            a.command(b"r", "pop active")
            with a.pop.orderly() as pair:
                exchange(*pair)
            quiet(*new)
            assert sockets(b.proc.pid) == b.listeners
            with activate_queued_pop(a, b, existing) as fresh, b.smtp.orderly(TLS12) as fresh12:
                exchange(*existing, b"STAT")
                exchange(*fresh)
                exchange(*existing12, b"NOOP", b"250")
                exchange(*fresh12, b"EHLO test", b"250")
                quiet(*old, *new)
        a.stopped(clean=(3, 2))
        with b.pop.orderly() as pair:
            exchange(*pair)
        b.settled()
        b.drain()
        b.stopped(clean=(2, 1))


@contextmanager
def activate_queued_pop(a, b, existing, *, lose_reply=False):
    a.command(b"o", "pop paused")
    held = sockets(a.proc.pid)
    with queued_hello(b.pop) as client:
        # Drive both generations while only the incumbent's SMTP accepts
        # are enabled. The queued connection must stay in the shared backlog.
        exchange(*existing, b"STAT")
        b.step_paused()
        assert sockets(a.proc.pid) == held, "paused predecessor accepted TCP"
        assert sockets(b.proc.pid) == b.listeners, "paused candidate accepted TCP"
        quiet(client, a.pop.origin, b.pop.origin)

        if lose_reply:
            b.proc.stdin.write(b"r")
            b.line()  # Discard the activation reply to simulate its loss.
        else:
            a.command(b"p", "paused")
            b.activate()
            a.drain()
        client.do_handshake()
        b.pop.verify(client, TLS13)
        with b.pop.accept() as peer:
            b.pop.greet(client, peer)
            yield client, peer
            finish(client, peer)


def check_lost_activation_reply(binary, base, leaves, replacement, rotated):
    with ExitStack() as stack:
        shared = listener(stack), listener(stack)
        old = listener(stack), listener(stack)
        new = listener(stack), listener(stack)
        a = Generation(stack, binary, base, leaves, old, shared=shared)
        b = Generation(stack, binary, replacement, rotated, new, shared=shared)
        a.activate()
        b.baseline = len(os.listdir(f"/proc/{b.proc.pid}/fd"))
        with a.pop.orderly() as existing, a.smtp.orderly(TLS12) as sibling:
            with activate_queued_pop(a, b, existing, lose_reply=True) as candidate:
                b.command(b"x", "stale")
                # A rejected retry leaves an active candidate accepting.
                with b.pop.orderly() as fresh:
                    exchange(*fresh)
                exchange(*existing)
                with a.smtp.orderly() as fresh:
                    exchange(*fresh, b"EHLO test", b"250")
                b.command(b"o", "pop paused")
                held = sockets(b.proc.pid)
                with queued_hello(a.pop) as client:
                    # Drive the candidate while the next client waits in the backlog.
                    exchange(*candidate, b"STAT")
                    assert sockets(b.proc.pid) == held, "paused candidate accepted TCP"
                    a.command(b"r", "pop active")
                    client.do_handshake()
                    a.pop.verify(client, TLS13)
                    with a.pop.accept() as peer:
                        exchange(client, peer)
                        finish(client, peer)
                exchange(*candidate)
                exchange(*existing, b"STAT")
                exchange(*sibling, b"NOOP", b"250")
                quiet(*old, *new)
        for server, clean in ((b, (2, 0)), (a, (2, 2))):
            server.settled()
            server.drain()
            server.stopped(clean=clean)


def run(binary, rounds):
    with TemporaryDirectory() as directory:
        base = Path(directory)
        leaves = [issue(base / host, host)[0] for host in (POP, SMTP)]
        replacement = base / "replacement"
        replacement.mkdir()
        rotated = [issue(replacement / host, host)[0] for host in (POP, SMTP)]
        assert all(old != new for old, new in zip(leaves, rotated))
        check_direct(binary, base, leaves)
        check_queued_response(binary, base, leaves)
        check_interruptions(binary, base, leaves)
        check_inherited_options(binary, base, leaves)
        check_expiry(binary, base, leaves)
        before = len(os.listdir("/proc/self/fd"))
        check_lost_activation_reply(binary, base, leaves, replacement, rotated)
        assert len(os.listdir("/proc/self/fd")) == before, "supervisor descriptor leak"
        print("PASS lost activation reply and per-listener rollback", flush=True)
        for _ in range(rounds):
            handover(binary, base, leaves, replacement, rotated)
            assert len(os.listdir("/proc/self/fd")) == before, "supervisor descriptor leak"
        print(f"PASS named listener isolation and guarded handover ({rounds} rounds)", flush=True)
        if socket.has_ipv6:
            try:
                with ExitStack() as stack:
                    listener(stack, ipv6=True)
            except OSError as exc:
                if exc.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                    raise
                print("SKIP no IPv6 loopback")
            else:
                check_interruptions(binary, base, leaves, ipv6=True)
                check_inherited_options(binary, base, leaves, ipv6=True)
                handover(binary, base, leaves, replacement, rotated, ipv6=True)
                assert len(os.listdir("/proc/self/fd")) == before, "IPv6 supervisor descriptor leak"
                print("PASS IPv6 named listener handover", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=1, help="repeat the full process handover")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if not sys.platform.startswith("linux") or not __debug__:
        parser.error("requires Linux and enabled Python assertions")
    run(str(args.binary.resolve()), args.rounds)
