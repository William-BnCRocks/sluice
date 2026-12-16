"""Exercise the two HTTP/1 CLI readers against independent TLS records."""
from itertools import chain, repeat
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

from otlp_tls import make_ca, make_leaf


CHUNKED = (
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"2\r\nh",
    b"e\r\n3\r\nllo\r\n0\r\n",
    b"\r\n",
)
SHORT = (b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", b"short")
# Larger than the load generator's original 4 KiB read buffer. The next
# response must begin at a status line, even when several reads were needed.
FIRST = (b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n", b"x" * 5000)
CLOSE = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",)


def fragmented_response():
    # Each sendall writes a separate TLS record. Cross the old 65,536-read
    # cutoff with a modest body, then verify a second response on this socket.
    size = 65_537
    head = f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode()
    return chain((head,), repeat(b"x", size))


def serve_connection(context, listener, responses, keep_alive_requests):
    raw, _ = listener.accept()
    with raw:
        raw.settimeout(5)
        with context.wrap_socket(raw, server_side=True) as conn:
            for index, pieces in enumerate(responses):
                request = bytearray()
                while b"\r\n\r\n" not in request:
                    data = conn.recv(4096)
                    assert data and len(request) < 8192, request
                    request.extend(data)
                assert request.startswith(b"GET "), request
                if index < keep_alive_requests:
                    assert b"connection: keep-alive" in request.lower().split(b"\r\n"), request
                deadline = monotonic() + 15
                for piece in pieces:
                    if monotonic() >= deadline:
                        raise TimeoutError("sending TLS response records")
                    conn.sendall(piece)
            # Send TLS close_notify even for the incomplete HTTP body.
            # A client reporting an error may close without replying.
            try:
                conn.unwrap().close()
            except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                pass


def exercise(context, ca, binary, load, reuse, truncated, replace=False, first=FIRST):
    final = SHORT if truncated else CHUNKED
    responses = (first, final) if reuse else (final,)
    count = len(responses) + int(replace)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)
        args = [binary, "--port", str(listener.getsockname()[1]), "--cacert", ca, "-n", str(count)]
        if load:
            args += ["-c", "1"]
            if reuse:
                args.append("--keep-alive")
        else:
            args.append("--allow-loopback")
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                if replace:
                    serve_connection(context, listener, (CLOSE,), keep_alive_requests=1)
                # The client requests close on its last GET. The pooled load
                # worker requests keep-alive even on its last sample.
                keep_alive_requests = len(responses) if load and reuse else len(responses) - 1
                serve_connection(context, listener, responses, keep_alive_requests)
                output = proc.communicate(timeout=5)[0].decode()
            finally:
                if proc.poll() is None:
                    proc.kill()
    if load:
        assert proc.returncode == 0, (args, output)
        assert f"2xx={count - int(truncated)} " in output, (args, output)
        assert f"errors={int(truncated)}\n" in output, (args, output)
    elif truncated:
        assert proc.returncode > 0 and "HTTP/1.1 200 OK |" not in output, (args, output)
    else:
        assert proc.returncode == 0 and "HTTP/1.1 200 OK | hello" in output, (args, output)
        if replace:
            assert "HTTP/1.1 200 OK | hello (pool_hits=1 pool_misses=2)" in output, (args, output)


def main(client, load):
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        ca_key, ca = make_ca(directory, "cli")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(*make_leaf(directory, ca_key, ca, "loopback", "IP:127.0.0.1", 1))
        for binary, is_load in ((client, False), (load, True)):
            for reuse in (False, True):
                for truncated in (False, True):
                    exercise(context, ca, binary, is_load, reuse, truncated)
        # After a server-requested close, keep pooling on the replacement
        # connection. Both remaining requests must use that same socket.
        exercise(context, ca, load, load=True, reuse=True, truncated=False, replace=True)
        exercise(context, ca, client, load=False, reuse=True, truncated=False, replace=True)
        exercise(context, ca, load, load=True, reuse=True, truncated=False, first=fragmented_response())
        print("Both TLS CLIs passed all eleven HTTP/1 framing cases.")


if __name__ == "__main__":
    main(*sys.argv[1:])
