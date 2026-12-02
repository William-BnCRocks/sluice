"""Loopback HTTPS fixture checks for the core-https example.

Usage: python3 fixture_test.py zig-out/bin/core-https

Generates a throwaway private CA, an unrelated CA and a server certificate for
`service.core-https.test`, serves HTTPS on an ephemeral 127.0.0.1 port from a
single in-process thread, and runs the example binary against it with
`--connect` pointing at the loopback socket. No external network is used.
"""
import argparse
import os
from pathlib import Path
import resource
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

HOST = "service.core-https.test"
WRONG_HOST = "other.core-https.test"
CHILD_CPU_SECONDS = 20
CHILD_WALL_SECONDS = 30
OPENSSL_WALL_SECONDS = 30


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


class Fixture:
    """Single-threaded HTTPS responder that records SNI and request heads."""

    def __init__(self, cert, key):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.context.sni_callback = self._sni
        self.sni = []
        self.requests = []
        self.handshake_failures = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stopping = Event()
        self.thread = Thread(target=self._run, name="core-https-fixture")

    def _sni(self, _sock, server_name, _context):
        self.sni.append(server_name)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.thread.join(timeout=10)
        self.listener.close()
        assert not self.thread.is_alive(), "fixture thread did not stop"

    def _run(self):
        while not self.stopping.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            with raw:
                raw.settimeout(5)
                try:
                    with self.context.wrap_socket(raw, server_side=True) as tls:
                        self._serve(tls)
                except (ssl.SSLError, OSError):
                    self.handshake_failures += 1

    def _serve(self, tls):
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 16384:
            chunk = tls.recv(4096)
            if not chunk:
                return
            head += chunk
        lines = head.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        fields = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
        self.requests.append((lines[0], fields))
        body = f"ok sni={self.sni[-1] if self.sni else None} host={fields.get('host')} {tls.version()}".encode()
        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                    b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def wait_until(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)
    return True


def limit_child():
    resource.setrlimit(resource.RLIMIT_CPU, (CHILD_CPU_SECONDS, CHILD_CPU_SECONDS + 1))


def run_client(binary, *args):
    proc = subprocess.Popen([binary, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            preexec_fn=limit_child, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=CHILD_WALL_SECONDS)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    return proc.returncode, out.decode(), err.decode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    binary = str(Path(parser.parse_args().binary).resolve())

    with TemporaryDirectory(prefix="core-https-") as tmp:
        directory = Path(tmp)
        ca_key, ca_cert = make_ca(directory, "fixture-ca")
        _, other_ca = make_ca(directory, "unrelated-ca")
        leaf_key, leaf_cert = make_leaf(directory, ca_key, ca_cert)

        with Fixture(leaf_cert, leaf_key) as fixture:
            dial = f"127.0.0.1:{fixture.port}"

            def fetch(host, ca, path="/hello?from=core-https"):
                trust = ["--ca-file", str(ca)] if ca is not None else []
                return run_client(binary, "--connect", dial, "--timeout-ms", "5000", *trust,
                                  f"https://{host}:{fixture.port}{path}")

            code, out, err = fetch(HOST, ca_cert)
            assert code == 0, (code, out, err, fixture.requests)
            assert out.splitlines()[0] == "HTTP 200", out
            assert f"sni={HOST} host={HOST}:{fixture.port}" in out, out
            assert fixture.requests == [("GET /hello?from=core-https HTTP/1.1",
                                         {"host": f"{HOST}:{fixture.port}", "connection": "close"})], fixture.requests
            assert fixture.sni == [HOST], fixture.sni
            print("accepted: configured CA + URL DNS name over loopback dial override:", out.splitlines()[1])

            cases = [
                ("wrong DNS name", WRONG_HOST, ca_cert, "CertificateHostMismatch"),
                ("unrelated CA", HOST, other_ca, "TlsCertificateNotVerified"),
            ]
            for label, host, ca, expected in cases:
                failures = fixture.handshake_failures
                code, out, err = fetch(host, ca)
                assert code == 1 and out == "", (label, code, out, err)
                assert err.strip() == f"core-https: {expected}", (label, err)
                assert fixture.sni[-1] == host, (label, fixture.sni)
                assert len(fixture.requests) == 1, (label, fixture.requests)
                assert wait_until(lambda: fixture.handshake_failures == failures + 1), label
                print(f"rejected: {label} -> {expected}")

            # The default system trust store must not know the throwaway CA.
            code, out, err = fetch(HOST, None)
            assert code == 1 and out == "", (code, out, err)
            assert len(fixture.requests) == 1, fixture.requests
            print("rejected: system trust store ->", err.strip())

    print("core-https fixture checks passed")


if __name__ == "__main__":
    main()
