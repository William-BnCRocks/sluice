"""Linux loopback test for the standalone TLS stream consumer.

Run python3 tests/tls_stream_consumer.py examples/tls-stream/zig-out/bin/tls-stream
with --batches 10 for 10,000 reproducible duplex exchanges.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import random
import re
import select
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time

from tls_min_version import issue
from tls_stream import Endpoint, TIMEOUT, TLS12, TLS13, context, expect, listener, quiet, sockets


HOST = "stream.example.test"
CAPACITY = 32
BOUNDARIES = (1, 2, 64, 511, 513, 1025, 4095, 8192, 16383, 16384, 16385, 20003)


def finish(client, peer):
    peer.shutdown(socket.SHUT_WR)
    with client.unwrap() as raw:
        assert peer.recv(1) == b""
        assert raw.recv(1) == b""


def check_capacity(endpoint):
    with ExitStack() as stack:
        busy = [stack.enter_context(endpoint.session()) for _ in range(CAPACITY)]
        raw = stack.enter_context(endpoint.connect())
        queued = stack.enter_context(context(TLS13).wrap_socket(
            raw, server_hostname=HOST, do_handshake_on_connect=False))
        queued.setblocking(False)
        try:
            queued.do_handshake()
        except ssl.SSLWantReadError:
            pass
        else:
            raise AssertionError("accepted beyond capacity")
        quiet(queued, endpoint.origin, timeout=.08)
        finish(*busy.pop())
        queued.settimeout(TIMEOUT)
        queued.do_handshake()
        assert queued.getpeercert(binary_form=True) == endpoint.leaf
        with endpoint.accept() as peer:
            peer.sendall(b"ready\r\n")
            expect(queued, b"ready\r\n")
            finish(queued, peer)
        for client, peer in busy:
            client.sendall(b"\x00x")
            expect(peer, b"\x00x")
            finish(client, peer)


def split(data, rng):
    if len(data) == 1:
        return [data]
    cut = rng.randrange(1, len(data))
    return [data[:cut], data[cut:]]


def exchange(pair, seed):
    client, peer = pair
    rng = random.Random(seed)
    sent, received = 0, 0
    for index in range(100):
        try:
            up = rng.randbytes(rng.choice(BOUNDARIES))
            down = rng.randbytes(rng.choice(BOUNDARIES))
            left, right = split(up, rng), split(down, rng)
            while left or right:
                if left and (not right or rng.getrandbits(1)):
                    client.sendall(left.pop(0))
                else:
                    peer.sendall(right.pop(0))
            if rng.getrandbits(1):
                expect(client, down)
                expect(peer, up)
            else:
                expect(peer, up)
                expect(client, down)
            sent += len(up)
            received += len(down)
        except Exception as exc:
            raise AssertionError(("duplex exchange", seed, index)) from exc
    finish(client, peer)
    return sent, received


def wait_for_sockets(proc, expected):
    end = time.monotonic() + TIMEOUT
    while sockets(proc.pid) != expected:
        assert proc.poll() is None and time.monotonic() < end, (expected, sockets(proc.pid))
        time.sleep(.01)


def run(binary, base, batches):
    leaf, pem = issue(base / HOST, HOST)
    bundle = base / "bundle.pem"
    bundle.write_bytes(pem)
    bundle.chmod(0o600)
    with ExitStack() as stack:
        origin = listener(stack)
        proc = stack.enter_context(subprocess.Popen([
            binary, "--port", "0", "--upstream-port", str(origin.getsockname()[1]),
            "--sni-host", HOST, "--bundle", bundle, "--tls-min-version", "1.2",
        ], cwd=base, stderr=subprocess.PIPE))
        stack.callback(proc.kill)
        assert select.select([proc.stderr], [], [], TIMEOUT)[0], "startup timed out"
        line = proc.stderr.readline()
        match = re.fullmatch(rb"tls-stream listening on 127\.0\.0\.1:(\d+)\n", line)
        assert match, line
        endpoint = Endpoint(int(match[1]), HOST, leaf, origin)
        baseline = sockets(proc.pid)
        assert len(baseline) == 1
        check_capacity(endpoint)
        wait_for_sockets(proc, baseline)
        print("PASS queued client resumes on slot release, all other sessions preserved", flush=True)

        up, down = 0, 0
        with ThreadPoolExecutor(max_workers=10) as pool:
            for batch in range(batches):
                with ExitStack() as group:
                    pairs = [group.enter_context(endpoint.session(TLS12 if i % 2 else TLS13)) for i in range(10)]
                    jobs = [pool.submit(exchange, pair, batch * 10 + i) for i, pair in enumerate(pairs)]
                    for job in jobs:
                        sent, received = job.result(timeout=60)
                        up += sent
                        down += received
                wait_for_sockets(proc, baseline)
        print(f"PASS {batches * 1000} duplex exchanges, {up} bytes up, {down} bytes down", flush=True)

        with endpoint.session(TLS12) as (client, peer):
            in_flight = sorted(set(sockets(proc.pid)) - set(baseline))
            assert len(in_flight) == 2
            proc.send_signal(signal.SIGTERM)
            wait_for_sockets(proc, in_flight)
            client.sendall(b"LAST\r\n")
            expect(peer, b"LAST\r\n")
            peer.sendall(b"+OK done\r\n")
            expect(client, b"+OK done\r\n")
            finish(client, peer)
        assert proc.wait(timeout=TIMEOUT) == 0, proc.stderr.read()[-600:]
        print("PASS SIGTERM retains in-flight session through clean shutdown", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--batches", type=int, default=1)
    args = parser.parse_args()
    if args.batches < 1:
        parser.error("--batches must be positive")
    with TemporaryDirectory() as directory:
        run(args.binary.resolve(), Path(directory), args.batches)
