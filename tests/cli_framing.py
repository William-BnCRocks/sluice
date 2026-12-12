"""Exercise the two HTTP/1 CLI readers against independent TLS records."""
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory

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


def exercise(context, ca, binary, load, reuse, truncated):
    count = 2 if reuse else 1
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
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(5)
                    with context.wrap_socket(raw, server_side=True) as conn:
                        for index in range(count):
                            request = bytearray()
                            while b"\r\n\r\n" not in request:
                                data = conn.recv(4096)
                                assert data and len(request) < 8192, (args, index, request)
                                request.extend(data)
                            assert request.startswith(b"GET "), request
                            pieces = FIRST if index + 1 < count else (SHORT if truncated else CHUNKED)
                            for piece in pieces:
                                conn.sendall(piece)
                        # Send TLS close_notify even for the incomplete HTTP body.
                        # A client reporting an error may close without replying.
                        try:
                            conn.unwrap().close()
                        except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                            pass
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
        print("Both TLS CLIs passed all eight HTTP/1 framing cases.")


if __name__ == "__main__":
    main(*sys.argv[1:])
