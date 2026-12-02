"""Loopback HTTPS fixture checks for the core-https example.

Usage: python3 fixture_test.py zig-out/bin/core-https [--live-url https://example.com/]

Generates a throwaway private CA, an unrelated CA and a server certificate for
`service.core-https.test`, serves HTTPS on an ephemeral 127.0.0.1 port from a
single in-process thread, and runs the example binary against it with
`--connect` pointing at the loopback socket. No external network is used unless
`--live-url` is given.

`--live-url` names a public HTTPS URL whose issuer the OS trusts. The URL must
be accepted with the OS roots and rejected with `--ca-file` holding only the
throwaway CA, both through name resolution and through `--connect` to a
resolved address. This is the case where the stock Windows TLS client would
fall back to the OS verifier.
"""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
import time
from urllib.parse import urlsplit

HOST = "service.core-https.test"
WRONG_HOST = "other.core-https.test"
MAX_BODY_BYTES = 64 * 1024  # main.zig `max_body_bytes`
CHILD_WALL_SECONDS = 30
OPENSSL_WALL_SECONDS = 30
SERVER_SOCKET_SECONDS = 5


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=OPENSSL_WALL_SECONDS)


def make_ca(directory, name):
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    openssl("req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN=core-https {name}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return key, cert


def make_leaf(directory, ca_key, ca_cert):
    key, csr, cert, ext = (directory / n for n in ("leaf.key", "leaf.csr", "leaf.pem", "leaf.ext"))
    ext.write_text(f"subjectAltName=DNS:{HOST}\nbasicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={HOST}")
    openssl("x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
            "-set_serial", "4242", "-days", "2", "-sha256", "-extfile", str(ext), "-out", str(cert))
    return key, cert


def pattern(n):
    return bytes(b"0123456789abcdef"[i % 16] for i in range(n))


def chunked(*parts):
    return b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in parts) + b"0\r\n\r\n"


# path -> (response bytes after the head's status line, how the server ends the connection)
#   "close_notify": TLS shutdown, then TCP close; "tcp_close": TCP shutdown without close_notify.
LARGE = pattern(40 * 1024)  # several TLS records and several reads
ROUTES = {
    "/large": (b"Content-Length: %d\r\n\r\n" % len(LARGE) + LARGE, "close_notify"),
    "/chunked": (b"Transfer-Encoding: chunked\r\n\r\n" + chunked(b"hello ", pattern(20000), b" bye"),
                 "close_notify"),
    "/until-close": (b"\r\n" + pattern(3000), "close_notify"),
    "/short-length": (b"Content-Length: 100\r\n\r\n" + pattern(40), "close_notify"),
    "/short-length-no-notify": (b"Content-Length: 100\r\n\r\n" + pattern(40), "tcp_close"),
    "/short-chunked": (b"Transfer-Encoding: chunked\r\n\r\n" + b"10\r\n" + pattern(16) + b"\r\n", "close_notify"),
    "/until-close-no-notify": (b"\r\n" + pattern(100), "tcp_close"),
    "/too-large": (b"Content-Length: %d\r\n\r\n" % (MAX_BODY_BYTES + 1) + pattern(MAX_BODY_BYTES + 1),
                   "close_notify"),
}


class Fixture:
    """Single-threaded HTTPS responder that records every connection it accepts."""

    def __init__(self, cert, key):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.context.sni_callback = self._sni
        self.lock = Lock()
        self.connections = []  # dicts: sni, handshake_error, request
        self.current = None
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stopping = Event()
        self.thread = Thread(target=self._run, name="core-https-fixture")

    def _sni(self, _sock, server_name, _context):
        self.current["sni"] = server_name

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.thread.join(timeout=10)
        self.listener.close()
        assert not self.thread.is_alive(), "fixture thread did not stop"

    def snapshot(self):
        with self.lock:
            return list(self.connections)

    def _run(self):
        while not self.stopping.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            self.current = {"sni": None, "handshake_error": None, "request": None}
            raw.settimeout(SERVER_SOCKET_SECONDS)
            tls = self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
            try:
                tls.do_handshake()
            except (ssl.SSLError, OSError) as err:
                self.current["handshake_error"] = repr(err)
            else:
                try:
                    self._serve(tls)
                except (ssl.SSLError, OSError):
                    pass
            finally:
                tls.close()
                with self.lock:
                    self.connections.append(self.current)

    def _serve(self, tls):
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 16384:
            chunk = tls.recv(4096)
            if not chunk:
                return
            head += chunk
        lines = head.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        fields = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
        self.current["request"] = (lines[0], fields)
        target = lines[0].split(" ")[1]
        rest, ending = ROUTES.get(target.split("?")[0], (None, "close_notify"))
        if rest is None:
            body = f"ok sni={self.current['sni']} host={fields.get('host')} target={target}".encode()
            rest = b"Content-Length: %d\r\n\r\n" % len(body) + body
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n" + rest)
        if ending == "tcp_close":
            tls.shutdown(socket.SHUT_RDWR)  # plain TCP shutdown; SSLSocket sends no close_notify here
        else:
            tls.unwrap()  # sends close_notify and waits for the client's


def wait_until(predicate, seconds=SERVER_SOCKET_SECONDS + 5):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)
    return True


def run_client(binary, *args):
    proc = subprocess.run([binary, *args], capture_output=True, timeout=CHILD_WALL_SECONDS)
    return proc.returncode, proc.stdout, proc.stderr.decode()


@contextmanager
def windows_runner_root(pem):
    """Temporarily trust this fixture CA on a disposable hosted Windows runner."""
    if os.name != "nt" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("--windows-runner-root requires a GitHub-hosted Windows runner")
    cert = ssl.PEM_cert_to_DER_cert(pem.read_text(encoding="ascii"))
    thumbprint = hashlib.sha1(cert).hexdigest()  # Windows certificate store identifier
    subprocess.run(["certutil.exe", "-f", "-addstore", "Root", str(pem)], check=True, timeout=30)
    try:
        yield
    finally:
        subprocess.run(["certutil.exe", "-delstore", "Root", thumbprint], check=True, timeout=30)


def live_probe(binary, url, excluding_ca):
    """An OS-trusted issuer is accepted by default and excluded by --ca-file."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("--live-url requires an absolute HTTPS URL")
    port = parsed.port or 443

    def excluded(label, override):
        code, out, err = run_client(binary, *override, "--ca-file", str(excluding_ca), url)
        assert code == 1 and not out, (label, code, out[:200], err)
        assert err.strip() == "core-https: TlsCertificateNotVerified", (label, err)
        print(f"live, --ca-file without its issuer, {label}: rejected")

    code, out, err = run_client(binary, url)
    assert code == 0 and out.startswith(b"HTTP "), (code, out[:200], err)
    excluded("resolved", [])

    # One address family may have no route on this runner. Compare policies on
    # the same address after establishing it is reachable with the default.
    addresses = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    errors = []
    for family, _, _, _, sockaddr in addresses:
        dial = f"[{sockaddr[0]}]:{port}" if family == socket.AF_INET6 else f"{sockaddr[0]}:{port}"
        override = ["--connect", dial]
        try:
            code, out, err = run_client(binary, *override, url)
        except subprocess.TimeoutExpired:
            errors.append((dial, "timeout"))
            continue
        if code == 0 and out.startswith(b"HTTP "):
            excluded(dial, override)
            return
        errors.append((dial, err))
    raise AssertionError(("no reachable system-trusted address", errors))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--live-url", help="opt-in public HTTPS URL whose issuer the OS trusts")
    parser.add_argument("--windows-runner-root", action="store_true",
                        help="also test an OS-trusted private CA on a disposable hosted Windows runner")
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())

    with TemporaryDirectory(prefix="core-https-") as tmp:
        directory = Path(tmp)
        ca_key, ca_cert = make_ca(directory, "fixture-ca")
        _, other_ca = make_ca(directory, "unrelated-ca")
        leaf_key, leaf_cert = make_leaf(directory, ca_key, ca_cert)

        with Fixture(leaf_cert, leaf_key) as fixture:
            dial = f"127.0.0.1:{fixture.port}"
            origin = f"{HOST}:{fixture.port}"

            def fetch(target, ca=ca_cert, host=HOST, connect=True):
                """Runs the client; returns its result and the one new server-side connection."""
                before = len(fixture.snapshot())
                trust = ["--ca-file", str(ca)] if ca is not None else []
                override = ["--connect", dial] if connect else []
                code, out, err = run_client(binary, *override, *trust,
                                            f"https://{host}:{fixture.port}{target}")
                assert wait_until(lambda: len(fixture.snapshot()) == before + 1), (target, fixture.snapshot())
                return code, out, err, fixture.snapshot()[-1]

            def accepted(target, expected_line, expected_body, ca=ca_cert):
                code, out, err, conn = fetch(target, ca=ca)
                assert code == 0, (target, code, out[:200], err, conn)
                assert conn["sni"] == HOST and conn["handshake_error"] is None, conn
                assert conn["request"] == (expected_line, {"host": origin, "connection": "close"}), conn
                assert out == b"HTTP 200\n" + expected_body, (target, out[:200], len(out))
                return out

            out = accepted("/hello?from=core-https", "GET /hello?from=core-https HTTP/1.1",
                           f"ok sni={HOST} host={origin} target=/hello?from=core-https".encode())
            print("accepted: configured CA + URL DNS name over loopback dial override:", out.decode().splitlines()[1])

            # An absolute DNS name retains its final dot for HTTP and lookup.
            # TLS SNI and certificate DNS names omit that root dot.
            dotted = HOST + "."
            code, out, err, conn = fetch("/absolute", host=dotted)
            assert code == 0 and out.startswith(b"HTTP 200\n"), (code, err, conn)
            assert conn["sni"] == HOST and conn["handshake_error"] is None, conn
            assert conn["request"] == ("GET /absolute HTTP/1.1",
                                       {"host": f"{dotted}:{fixture.port}", "connection": "close"}), conn

            for url_target, wire_target in [
                ("?x=1", "/?x=1"),
                ("#only-fragment", "/"),
                ("/a%20b/c%2Fd?q=%41&r=b%26c#frag%20x", "/a%20b/c%2Fd?q=%41&r=b%26c"),
            ]:
                accepted(url_target, f"GET {wire_target} HTTP/1.1",
                         f"ok sni={HOST} host={origin} target={wire_target}".encode())
                print(f"request target: {url_target!r} -> {wire_target}")

            for path, body in [
                ("/large", LARGE),
                ("/chunked", b"hello " + pattern(20000) + b" bye"),
                ("/until-close", pattern(3000)),
            ]:
                accepted(path, f"GET {path} HTTP/1.1", body)
                print(f"complete body: {path} ({len(body)} bytes)")

            for path, expected in [
                ("/short-length", "Incomplete"),
                ("/short-chunked", "Incomplete"),
                ("/short-length-no-notify", "TlsConnectionTruncated"),
                ("/until-close-no-notify", "TlsConnectionTruncated"),
                ("/too-large", "PayloadTooLarge"),
            ]:
                code, out, err, conn = fetch(path)
                assert code == 1 and out == b"", (path, code, out[:200], err)
                assert err.strip() == f"core-https: {expected}", (path, err)
                assert conn["request"] is not None and conn["request"][0] == f"GET {path} HTTP/1.1", conn
                print(f"reported: {path} -> {expected}")

            def rejected(label, host, ca, expected, connect=True):
                code, out, err, conn = fetch("/hello", ca=ca, host=host, connect=connect)
                assert code == 1 and out == b"", (label, code, out, err)
                assert err.strip() == f"core-https: {expected}", (label, err)
                # This fixture saw the ClientHello with the URL name, then the client
                # abandoned the handshake, so no request was ever sent.
                assert conn["sni"] == host, (label, conn)
                assert conn["handshake_error"] is not None, (label, conn)
                assert conn["request"] is None, (label, conn)
                print(f"rejected: {label} -> {expected} (server: {conn['handshake_error']})")

            rejected("wrong DNS name", WRONG_HOST, ca_cert, "CertificateHostMismatch")
            rejected("unrelated CA", HOST, other_ca, "TlsCertificateNotVerified")
            # The OS trust store (which must be non-empty) does not know the throwaway CA.
            rejected("system trust store", HOST, None, "TlsCertificateNotVerified")
            # Without --connect the URL host is resolved and dialed (`localhost` from the
            # hosts file); the name check still applies to that host.
            rejected("resolved localhost", "localhost", ca_cert, "CertificateHostMismatch", connect=False)

            if args.windows_runner_root:
                with windows_runner_root(ca_cert):
                    accepted("/hello", "GET /hello HTTP/1.1",
                             f"ok sni={HOST} host={origin} target=/hello".encode(), ca=None)
                    rejected("OS-trusted issuer absent from CA file", HOST, other_ca,
                             "TlsCertificateNotVerified")

        if args.live_url:
            live_probe(binary, args.live_url, ca_cert)

    print("core-https fixture checks passed")


if __name__ == "__main__":
    main()
