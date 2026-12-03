"""Verify OTLP span export to a loopback HTTPS collector with a private test CA.

Usage: python3 tests/otlp_tls.py OTLP_TLS_FIXTURE OTLP_RESOLVE_FIXTURE
(`zig build otlp-tls-test` passes both binaries.)

Generates a throwaway CA, an unrelated CA and server certificates for
`collector.otlp-tls.test`, for the address 127.0.0.1 and for another address
with the `openssl` command in a temporary directory, plus a certificate for
`collector.otlp-tls.test` from the same CA whose validity ended in 2020.
The collector serves HTTPS on an ephemeral 127.0.0.1 port from one thread and
records the SNI, handshake result, request head and body of each connection.
A plain TCP listener on [::1] with the same port only counts connections.

The fixture binary trusts only the CA file it is given; no trust store of the
host or the process is read or changed. Names resolve through the test
resolver helper, which prints an address file written here, so the exporter
dials loopback while SNI, certificate checks and `Host` use the URL name.
No external network is used.
"""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
import time

HOST = "collector.otlp-tls.test"
WRONG_HOST = "other.otlp-tls.test"
IP_HOST = "127.0.0.1"
# Mirrors `otlp_export.response_bytes_max`.
RESPONSE_BYTES_MAX = 16 * 1024
CHILD_WALL_SECONDS = 30
OPENSSL_WALL_SECONDS = 30
SERVER_SOCKET_SECONDS = 5
OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
PARTIAL_BODY = b'{"partialSuccess":{"rejectedSpans":"1","errorMessage":"one span bad"}}'


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=OPENSSL_WALL_SECONDS)


def make_ca(directory, name):
    key, cert = directory / f"{name}.key", directory / f"{name}.pem"
    openssl("req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN=otlp-tls {name}",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return key, cert


def make_leaf(directory, ca_key, ca_cert, name, san, serial):
    key, csr, cert, ext = (directory / f"{name}.{n}" for n in ("key", "csr", "pem", "ext"))
    ext.write_text(f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", str(key), "-out", str(csr), "-subj", f"/CN=otlp-tls {name}")
    openssl("x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
            "-set_serial", str(serial), "-days", "2", "-sha256", "-extfile", str(ext), "-out", str(cert))
    return cert, key


def make_expired_leaf(directory, ca_key, ca_cert, name, san, serial):
    """Issues a leaf like `make_leaf` with a fixed validity in the past.
    `openssl ca` takes explicit dates on every OpenSSL version."""
    key, csr, cert, ext, conf = (directory / f"{name}.{n}" for n in ("key", "csr", "pem", "ext", "cnf"))
    ext.write_text(f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    (directory / f"{name}.index").write_text("")
    (directory / f"{name}.serial").write_text(f"{serial:04X}\n")
    # Forward slashes: the config parser reads a backslash as an escape.
    conf.write_text(f"[ca]\ndefault_ca = issuer\n[issuer]\ndatabase = {(directory / (name + '.index')).as_posix()}\n"
                    f"new_certs_dir = {directory.as_posix()}\nserial = {(directory / (name + '.serial')).as_posix()}\n"
                    "default_md = sha256\npolicy = any\n[any]\ncommonName = supplied\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", str(key), "-out", str(csr), "-subj", f"/CN=otlp-tls {name}")
    openssl("ca", "-batch", "-notext", "-config", str(conf), "-cert", str(ca_cert), "-keyfile", str(ca_key),
            "-startdate", "200101000000Z", "-enddate", "200102000000Z", "-extfile", str(ext),
            "-in", str(csr), "-out", str(cert))
    return cert, key


class Collector:
    """Single-threaded HTTPS collector. `leaves` maps a name to a certificate
    and key; `leaf` selects the one presented. `reply` is the raw response, or
    a tuple of pieces written as separate TLS records with a pause after
    each. `delay` holds each accepted connection before the handshake and
    `ending` is "close_notify" or "tcp_close"."""

    def __init__(self, leaves):
        self.contexts = {}
        for name, (cert, key) in leaves.items():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
            context.sni_callback = self._sni
            self.contexts[name] = context
        self.lock = Lock()
        self.connections = []
        self.current = None
        self.leaf, self.reply, self.delay, self.ending = "dns", OK, 0.0, "close_notify"
        # The spare IPv6 listener shares the port; take one that is free on both.
        for _ in range(20):
            self.listener = socket.create_server(("127.0.0.1", 0))
            self.port = self.listener.getsockname()[1]
            try:
                self.spare = socket.create_server(("::1", self.port), family=socket.AF_INET6)
                break
            except OSError:
                self.listener.close()
        else:
            raise RuntimeError("no port is free on both 127.0.0.1 and [::1]")
        self.listener.settimeout(0.2)
        self.spare.settimeout(0.2)
        self.spare_accepted = 0
        self.stopping = Event()
        self.threads = [Thread(target=self._run, name="otlp-tls-collector"),
                        Thread(target=self._count_spare, name="otlp-tls-spare")]

    def _sni(self, _sock, server_name, _context):
        self.current["sni"] = server_name

    def __enter__(self):
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        for t in self.threads:
            t.join(timeout=10)
        self.listener.close()
        self.spare.close()
        assert not any(t.is_alive() for t in self.threads), "collector thread did not stop"

    def configure(self, leaf="dns", reply=OK, delay=0.0, ending="close_notify"):
        with self.lock:
            self.leaf, self.reply, self.delay, self.ending = leaf, reply, delay, ending

    def snapshot(self):
        with self.lock:
            return list(self.connections), self.spare_accepted

    def _count_spare(self):
        while not self.stopping.is_set():
            try:
                conn, _ = self.spare.accept()
            except socket.timeout:
                continue
            with self.lock:
                self.spare_accepted += 1
            conn.close()

    def _run(self):
        while not self.stopping.is_set():
            try:
                raw, _ = self.listener.accept()
            except socket.timeout:
                continue
            with self.lock:
                leaf, reply, delay, ending = self.leaf, self.reply, self.delay, self.ending
            self.current = {"sni": None, "handshake_error": None, "head": None, "body": None}
            time.sleep(delay)
            raw.settimeout(SERVER_SOCKET_SECONDS)
            tls = self.contexts[leaf].wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
            try:
                tls.do_handshake()
            except (ssl.SSLError, OSError) as err:
                self.current["handshake_error"] = repr(err)
            else:
                try:
                    self._serve(tls, reply, ending)
                except (ssl.SSLError, OSError):
                    pass
            finally:
                tls.close()
                with self.lock:
                    self.connections.append(self.current)

    def _serve(self, tls, reply, ending):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = tls.recv(4096)
            if not chunk:
                return
            data += chunk
        head, body = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        fields = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
        length = int(fields["content-length"])
        while len(body) < length:
            chunk = tls.recv(65536)
            if not chunk:
                return
            body += chunk
        self.current["head"] = (lines[0], fields)
        self.current["body"] = body
        pieces = reply if isinstance(reply, tuple) else (reply,)
        for piece in pieces:
            tls.sendall(piece)
            if len(pieces) > 1:
                time.sleep(0.05)  # the client drains each record before the next arrives
        if ending == "tcp_close":
            tls.shutdown(socket.SHUT_RDWR)  # TCP shutdown without close_notify
        else:
            tls.unwrap()  # sends close_notify and waits for the client's


def export(fixture, resolver, work, ca, host, port, addresses, attempt_ms=2000):
    (work / "addresses").write_bytes("".join(f"{a}\n" for a in addresses).encode("ascii") + b"end\n")
    url = f"https://{host}:{port}/v1/traces?tenant=a"
    proc = subprocess.run([fixture, ca, url, resolver, "addresses", str(attempt_ms)], cwd=work,
                          capture_output=True, timeout=CHILD_WALL_SECONDS, text=True)
    if proc.returncode != 0:
        raise AssertionError(f"fixture failed ({proc.returncode}): {proc.stderr}")
    counts = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", proc.stdout)}
    return counts


def expect(condition, message, *context):
    if not condition:
        raise AssertionError(message + "".join(f"\n  {c!r}" for c in context))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("fixture")
    parser.add_argument("resolver")
    args = parser.parse_args()
    fixture, resolver = os.path.abspath(args.fixture), os.path.abspath(args.resolver)

    with TemporaryDirectory(prefix="otlp-tls-") as tmp:
        work = Path(tmp)
        ca_key, ca_cert = make_ca(work, "ca")
        make_ca(work, "unrelated")
        leaves = {"dns": make_leaf(work, ca_key, ca_cert, "dns", f"DNS:{HOST}", 4243),
                  "ip": make_leaf(work, ca_key, ca_cert, "ip", f"IP:{IP_HOST}", 4244),
                  "other_ip": make_leaf(work, ca_key, ca_cert, "other-ip", "IP:127.0.0.2", 4245),
                  "expired": make_expired_leaf(work, ca_key, ca_cert, "expired", f"DNS:{HOST}", 4246)}

        with Collector(leaves) as collector:
            seen = 0

            def run(name, host=HOST, ca="ca.pem", addresses=("127.0.0.1",), attempt_ms=2000, **mode):
                nonlocal seen
                collector.configure(**mode)
                counts = export(fixture, resolver, work, ca, host, collector.port, addresses, attempt_ms)
                deadline = time.monotonic() + SERVER_SOCKET_SECONDS + 5
                while len(collector.snapshot()[0]) == seen and time.monotonic() < deadline:
                    time.sleep(0.01)
                connections, spare = collector.snapshot()
                new = connections[seen:]
                seen = len(connections)
                print(f"{name}: {counts}")
                return counts, new, spare

            # A trusted collector receives the POST with the URL name as SNI and Host.
            counts, conns, _ = run("trusted")
            expect(counts["exported"] == 1 and counts["failed_attempts"] == 0, "trusted export failed", counts)
            expect(len(conns) == 1 and conns[0]["sni"] == HOST, "SNI is not the URL name", conns)
            line, fields = conns[0]["head"]
            expect(line == "POST /v1/traces?tenant=a HTTP/1.1", "unexpected request line", line)
            expect(fields.get("host") == f"{HOST}:{collector.port}", "Host is not the URL authority", fields)
            expect(fields.get("accept-encoding") == "identity", "Accept-Encoding is not identity", fields)
            expect(fields.get("content-type") == "application/json", "unexpected Content-Type", fields)
            doc = json.loads(conns[0]["body"])
            spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
            expect(len(spans) == 1 and spans[0]["traceId"] == "4b" * 16, "unexpected spans", doc)

            # An absolute name keeps its dot in Host and drops it from SNI.
            counts, conns, _ = run("absolute name", host=HOST + ".")
            expect(counts["exported"] == 1, "absolute name export failed", counts)
            expect(conns[0]["sni"] == HOST, "SNI kept the root dot", conns)
            expect(conns[0]["head"][1].get("host") == f"{HOST}.:{collector.port}", "Host lost the root dot", conns)

            # A chunked partial success over TLS splits the batch without a retry.
            chunked = b"%x\r\n%s\r\n0\r\n\r\n" % (len(PARTIAL_BODY), PARTIAL_BODY)
            counts, conns, _ = run("partial success", reply=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunked)
            expect(counts["collector_rejected"] == 1 and counts["failed_attempts"] == 0, "partial success misread", counts)

            # A body without framing is complete only at close_notify.
            unframed = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}"
            counts, _, _ = run("unframed with close_notify", reply=unframed)
            expect(counts["exported"] == 1, "close_notify did not end the body", counts)
            counts, _, _ = run("unframed without close_notify", reply=unframed, ending="tcp_close")
            expect(counts["exported"] + counts["unconfirmed"] == 0 and counts["failed_attempts"] == 1,
                   "a TCP close without close_notify ended the body", counts)

            # A body that fills the response limit in separate records is
            # complete only at the following close_notify; one more byte in a
            # later record makes it too large.
            for extra in (0, 1):
                body = b"{}" + b" " * (RESPONSE_BYTES_MAX - 2 + extra)
                pieces = (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", body[:8000],
                          body[8000:RESPONSE_BYTES_MAX]) + ((body[RESPONSE_BYTES_MAX:],) if extra else ())
                counts, _, _ = run(f"unframed limit+{extra}", reply=pieces)
                expect(counts["failed_attempts"] == 0 and counts["exported"] == 1 - extra
                       and counts["unconfirmed"] == extra, f"unframed limit+{extra} misread", counts)

            # Malformed and oversized replies are failed attempts, never deliveries.
            for name, reply in (("oversized head", b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 9000 + b"\r\n\r\n"),
                                ("malformed status", b"HTTP/1.1 2x0 OK\r\nContent-Length: 2\r\n\r\n{}"),
                                ("short body", b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{}")):
                counts, conns, _ = run(name, reply=reply)
                expect(counts["exported"] + counts["unconfirmed"] == 0 and counts["failed_attempts"] == 1,
                       f"{name} was accepted", counts)
                expect(conns[0]["head"] is not None, f"{name}: request did not arrive", conns)

            # A different URL name, an unrelated root and a correctly named
            # certificate whose validity has ended are refused before HTTP.
            for name, host, ca, leaf in (("wrong host name", WRONG_HOST, "ca.pem", "dns"),
                                         ("unrelated root", HOST, "unrelated.pem", "dns"),
                                         ("expired certificate", HOST, "ca.pem", "expired")):
                counts, conns, _ = run(name, host=host, ca=ca, leaf=leaf)
                expect(counts["exported"] + counts["unconfirmed"] == 0 and counts["failed_attempts"] == 1,
                       f"{name} was accepted", counts)
                expect(len(conns) == 1 and conns[0]["sni"] == host and conns[0]["handshake_error"] is not None
                       and conns[0]["head"] is None, f"{name}: the collector saw a request", conns)

            # An address URL sends no SNI and needs an iPAddress name for it.
            counts, conns, _ = run("ip address", host=IP_HOST, leaf="ip")
            expect(counts["exported"] == 1 and counts["failed_attempts"] == 0, "ip address export failed", counts)
            expect(len(conns) == 1 and conns[0]["sni"] is None, "SNI was sent for an address", conns)
            expect(conns[0]["head"][1].get("host") == f"{IP_HOST}:{collector.port}", "Host is not the URL authority", conns)
            for name, leaf in (("other ip address", "other_ip"), ("name for an address", "dns")):
                counts, conns, _ = run(name, host=IP_HOST, leaf=leaf)
                expect(counts["exported"] + counts["unconfirmed"] == 0 and counts["failed_attempts"] == 1,
                       f"{name} was accepted", counts)
                expect(len(conns) == 1 and conns[0]["sni"] is None and conns[0]["handshake_error"] is not None
                       and conns[0]["head"] is None, f"{name}: the collector saw a request", conns)

            # With two candidates the first gets half the attempt to connect.
            # Once connected it is committed: a handshake held past that share
            # but within the attempt succeeds, and [::1] is never dialed.
            counts, conns, spare = run("slow handshake", addresses=("127.0.0.1", "::1"), attempt_ms=2000, delay=1.3)
            expect(counts["exported"] == 1 and counts["failed_attempts"] == 0, "slow handshake was cut off", counts)
            expect(counts["elapsed_ms"] >= 1300, "handshake was not held", counts)
            expect(len(conns) == 1 and conns[0]["head"] is not None, "slow handshake delivered nothing", conns)
            expect(spare == 0, "the second address was dialed after a connect succeeded", spare)

            # A handshake held past the whole attempt fails at its deadline.
            counts, conns, spare = run("stalled handshake", addresses=("127.0.0.1", "::1"), attempt_ms=800, delay=1.6)
            expect(counts["exported"] == 0 and counts["failed_attempts"] == 1, "stalled handshake was accepted", counts)
            expect(counts["elapsed_ms"] < 1500, "stalled handshake outlived the attempt", counts)
            expect(conns[0]["head"] is None, "stalled handshake delivered a request", conns)
            expect(spare == 0, "the second address was dialed after a connect succeeded", spare)
    print("otlp_tls: all checks passed")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as err:
        print(f"otlp_tls: FAILED: {err}", file=sys.stderr)
        sys.exit(1)
