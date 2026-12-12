"""Loopback ACME v2 lifecycle. Run on Linux with aioquic, cryptography and a full server binary."""
import asyncio
from base64 import urlsafe_b64decode, urlsafe_b64encode
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
import errno
import fcntl
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from route_metrics_h3 import H3_ALPN, QuicConfiguration, request as h3_request

DNS = "edge.example.test"
LOOPBACK = "127.0.0.1"
PEM = serialization.Encoding.PEM
TOKEN = "challenge-fixture"
CHALLENGE = "/.well-known/acme-challenge/" + TOKEN


def decode(text):
    return urlsafe_b64decode(text + "===")


def key():
    return ec.generate_private_key(ec.SECP256R1())


def certificate(name, public, issuer_key, ca=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().issuer_name(ca.subject if ca else subject)
               .subject_name(subject).public_key(public).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=ca is None, path_length=None), critical=True))
    if ca:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
                   .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False))
    return builder.sign(issuer_key, hashes.SHA256())


def challenge(port):
    conn = HTTPConnection(LOOPBACK, port, timeout=2)
    try:
        conn.request("GET", CHALLENGE, headers={"Host": DNS})
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        conn.close()


class Authority(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, status=200, location=None, delay=None):
        pem = isinstance(data, bytes)
        body = data if pem else json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/pem-certificate-chain" if pem else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.server.nonce += 1
        self.send_header("Replay-Nonce", f"n-{self.server.nonce}")
        if location:
            self.send_header("Location", self.server.url + location)
        if delay:
            self.send_header("Retry-After", str(delay))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        assert self.path == "/directory"
        url = self.server.url
        self.reply(dict(newNonce=url + "/nonce", newAccount=url + "/account", newOrder=url + "/new"))

    def do_HEAD(self):
        assert self.path == "/nonce"
        self.reply(b"", 204)

    def do_POST(self):
        ca = self.server
        jws = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        head = json.loads(decode(jws["protected"]))
        assert head["nonce"] == f"n-{ca.nonce}" and head["url"] == ca.url + self.path
        if self.path == "/account":
            jwk = head["jwk"]
            assert ca.account is None or jwk == ca.account
            ca.account = jwk
            x, y = (int.from_bytes(decode(jwk[k]), "big") for k in ("x", "y"))
            ca.public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        else:
            assert head["kid"] == ca.url + "/acct/1"
        signature = decode(jws["signature"])
        der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        ca.public.verify(der, (jws["protected"] + "." + jws["payload"]).encode(), ec.ECDSA(hashes.SHA256()))
        payload = decode(jws["payload"])
        identifier = dict(type="dns", value=DNS)
        if self.path == "/account":
            self.reply({}, location="/acct/1")
        elif self.path == "/new":
            assert json.loads(payload)["identifiers"] == [identifier]
            ca.orders += 1
            ca.finalized.clear()
            authz = [ca.url + "/authz"] if ca.mode == "success" else []
            self.reply(dict(status="pending" if authz else "ready", authorizations=authz,
                            finalize=ca.url + "/finish"), 201, "/order")
        elif self.path == "/authz":
            self.reply(dict(status="pending", identifier=identifier, challenges=[
                dict(type="http-01", token=TOKEN, url=ca.url + "/ack")]))
        elif self.path == "/ack":
            thumb = sha256(json.dumps(ca.account, sort_keys=True, separators=(",", ":")).encode()).digest()
            expected = TOKEN.encode() + b"." + urlsafe_b64encode(thumb).rstrip(b"=")
            assert challenge(ca.http_port) == (200, expected)
            if getattr(ca, "check_h3", None):
                port, trust = ca.check_h3
                cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=DNS)
                cfg.load_verify_locations(cafile=str(trust))
                for host in (DNS, "localhost"):
                    status, body, _ = asyncio.run(h3_request(cfg, port, CHALLENGE, authorized=False,
                                                             authority=host.encode()))
                    assert status == (200 if host == DNS else 404), (host, status)
                    if host == DNS:
                        assert body == expected
            self.reply({})
        elif self.path == "/finish":
            csr = x509.load_der_x509_csr(decode(json.loads(payload)["csr"]))
            assert csr.is_signature_valid and csr.public_key() != ca.public
            assert csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value == x509.SubjectAlternativeName([x509.DNSName(DNS)])
            public = key().public_key() if ca.mode == "mismatch" else csr.public_key()
            ca.issued = certificate(DNS, public, ca.key, ca.root)
            self.reply(dict(status="processing"), delay=120 if ca.mode == "wait" else None)
            ca.finalized.set()
        elif self.path == "/order":
            assert not payload
            if ca.finalized.is_set():
                self.reply(dict(status="valid", certificate=ca.url + "/certificate"))
            else:
                self.reply(dict(status="ready"))
        elif self.path == "/certificate":
            assert not payload and ca.finalized.is_set()
            # The account-key read has completed. Block only the final publication.
            if getattr(ca, "publication_lock", None) is not None:
                fcntl.flock(ca.publication_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                ca.locked.set()
            self.reply(ca.issued.public_bytes(PEM) + ca.root.public_bytes(PEM))
        else:
            raise AssertionError(self.path)


def activate(descriptors, cmd):
    # Use a fresh interpreter instead of preexec_fn in the threaded CA process.
    sources = [int(fd) for fd in descriptors.split(",")]
    # Copy above the target range first so dup2 cannot clobber another source.
    copies = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3 + len(sources)) for fd in sources]
    for fd in sources:
        os.close(fd)
    for target, fd in enumerate(copies, 3):
        os.dup2(fd, target, inheritable=True)
    os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS=str(len(sources)),
                      LISTEN_FDNAMES="https:quic:http" if len(sources) == 3 else "https:quic")
    os.execv(cmd[0], cmd)


def start_server(binary, base, ca, enabled, stack):
    # Keep both transports bound across exec. TCP allocation cannot see UDP users.
    quic = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    for _ in range(16):
        https = stack.enter_context(socket.socket())
        https.bind((LOOPBACK, 0))
        tcp = https.getsockname()[1]
        try:
            quic.bind((LOOPBACK, tcp))
            break
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
    else:
        raise AssertionError("could not reserve a shared HTTPS and QUIC port")
    https.listen()
    fds = [https.fileno(), quic.fileno()]
    cmd = [binary, "--port", str(tcp), "--admin-token-file", "token", "--h3-max", "8"]
    if enabled:
        http = stack.enter_context(socket.socket())
        http.bind((LOOPBACK, 0))
        http.listen()
        ca.http_port = http.getsockname()[1]
        fds.append(http.fileno())
        cmd += ["--acme-server", ca.url[8:], "--acme-domain", DNS, "--acme-ca-file", "ca.pem",
                "--http-listen", f"{LOOPBACK}:{ca.http_port}"]
    else:
        cmd += ["--cert-dir", ".sluice-acme"]
    launcher = [sys.executable, str(Path(__file__).resolve()), "--activate", ",".join(map(str, fds))]
    return subprocess.Popen(launcher + cmd, cwd=base, pass_fds=fds), tcp


@contextmanager
def server(binary, base, ca, enabled=True):
    with ExitStack() as stack:
        proc, tcp = start_server(binary, base, ca, enabled, stack)
    with proc:
        def request(action="status", expected=200, *, verify_leaf=True):
            conn = HTTPSConnection(LOOPBACK, tcp, timeout=3, context=ssl._create_unverified_context())
            try:
                conn.connect()
                digest = sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
                conn.request("GET" if action == "status" else "POST", "/admin/acme/" + action,
                             headers={"Authorization": "Bearer fixture"})
                resp = conn.getresponse()
                body = json.loads(resp.read())
                assert resp.status == expected, (resp.status, body)
                if action == "status" and verify_leaf:
                    assert body["active_cert"] == "sha256:" + digest
                return body
            finally:
                conn.close()

        try:
            for _ in range(100):
                assert proc.poll() is None
                try:
                    request()
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            else:
                raise AssertionError("server did not start")
            yield request, tcp
        finally:
            proc.terminate()
            try:
                assert proc.wait(timeout=5) == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


def wait_for(request, phase):
    for _ in range(150):
        # Publication can fall between the handshake and the status read.
        # Verify the leaf on a new connection after observing the final state.
        status = request(verify_leaf=False)
        if status["state"] in ("ready", "failed"):
            assert status["state"] == phase, status
            assert request() == status
            return status
        time.sleep(.08)
    raise AssertionError(status)


def verify_h3(trust, port, name=DNS, *, expected_leaf=None):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=name)
    cfg.load_verify_locations(cafile=str(trust))
    status, _, _ = asyncio.run(h3_request(cfg, port, "/healthz", authorized=False, expected_leaf=expected_leaf))
    assert status == 200


def renew_behind_lock(ca, base, tcp, request, current, restored):
    """Observe a real blocked publisher before testing the TCP and QUIC listeners."""
    installed = current.resolve()
    old_leaf = ca.issued
    with (current.parent / ".save.lock").open("r+b") as guard:
        ca.locked = Event()
        ca.publication_lock = guard
        try:
            assert request("renew", 202) == {"queued": True}
            assert ca.locked.wait(8), "CA never reached publication"
            # Linux exposes blocked lock requests as arrow-prefixed rows. Waiting
            # for the row prevents a fast probe from beating the worker to fsync.
            inode = str((current.parent / ".save.lock").stat().st_ino)
            for _ in range(300):
                rows = Path("/proc/locks").read_text().splitlines()
                if any("->" in row and row.split()[-3].endswith(":" + inode) for row in rows):
                    break
                time.sleep(.01)
            else:
                raise AssertionError("publisher did not wait on .save.lock")
            status = request()
            assert status["state"] == "issuing" and status["active_cert"] == restored["active_cert"]
            assert status["generation"] == restored["generation"] and current.resolve() == installed
            request("renew", 409)
            verify_h3(base / "ca.pem", tcp, expected_leaf=old_leaf)
        finally:
            ca.publication_lock = None
            fcntl.flock(guard, fcntl.LOCK_UN)
    return wait_for(request, "ready")


def run(binary, base, ca):
    ca.key, transport = key(), key()
    ca.root = certificate("Issuer", ca.key.public_key(), ca.key)
    (base / "ca.pem").write_bytes(ca.root.public_bytes(PEM))
    (base / "server.pem").write_bytes(certificate("localhost", transport.public_key(), ca.key, ca.root).public_bytes(PEM))
    (base / "server.key").write_bytes(transport.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (base / "token").write_text("fixture")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(base / "server.pem", base / "server.key")
    context.set_alpn_protocols(["http/1.1"])
    ca.socket = context.wrap_socket(ca.socket, server_side=True)
    ca.url = f"https://localhost:{ca.server_port}"
    ca.nonce, ca.account, ca.finalized, ca.orders = 0, None, Event(), 0
    thread = Thread(target=ca.serve_forever, daemon=True)
    thread.start()
    current = base / ".sluice-acme/current"
    try:
        ca.mode = "wait"
        with server(binary, base, ca) as (request, tcp):
            initial = request()
            old = current.resolve()
            bootstrap = old / "fullchain.pem"
            assert ca.finalized.wait(6), request()
            assert request()["state"] == "issuing"
            request("renew", 409)
            verify_h3(bootstrap, tcp, "localhost")
            assert current.resolve() == old
        assert current.resolve() == old
        ca.mode = "mismatch"
        with server(binary, base, ca) as (request, tcp):
            failed = wait_for(request, "failed")
            assert failed["error"] == "KeyMismatch", failed
            assert time.time() < failed["next_attempt_epoch"] <= time.time() + 60
            assert failed["active_cert"] == initial["active_cert"] and failed["generation"] == initial["generation"]
            assert current.resolve() == old
            verify_h3(bootstrap, tcp, "localhost")
            # Force a storage failure after validation and staging of both contexts.
            obstruction = current.parent / "current.tmp-gen-0000000000000002"
            obstruction.mkdir()
            ca.mode = "blocked"
            request("renew", 202)
            blocked = wait_for(request, "failed")
            assert blocked["error"] == "PathAlreadyExists", blocked
            assert blocked["active_cert"] == initial["active_cert"] and blocked["generation"] == initial["generation"]
            assert current.resolve() == old
            verify_h3(bootstrap, tcp, "localhost")
            obstruction.rmdir()
            # An interrupted pointer swap can leave a dangling temporary link.
            # Reserve its number while keeping the previous generation readable.
            obstruction.symlink_to("gen-0000000000000002")
            ca.mode = "success"
            assert request("renew", 202) == {"queued": True}
            ready = wait_for(request, "ready")
            assert ready["generation"] == initial["generation"] + 1
            assert ready["active_cert"] == "sha256:" + ca.issued.fingerprint(hashes.SHA256()).hex()
            assert current.resolve().name == "gen-0000000000000003"
            assert bootstrap.is_file() and not obstruction.is_symlink()
            assert challenge(ca.http_port)[0] == 404
            verify_h3(base / "ca.pem", tcp)
        orders = ca.orders
        installed = current.resolve()
        start = int(ca.issued.not_valid_before_utc.timestamp())
        lifetime = int(ca.issued.not_valid_after_utc.timestamp()) - start
        seed = int.from_bytes(ca.issued.fingerprint(hashes.SHA256())[:8], "big")
        assert ready["next_attempt_epoch"] == start + lifetime * 2 // 3 - seed % (lifetime // 20)
        with server(binary, base, ca) as (request, tcp):
            restored = request()
            assert restored["state"] == "ready", restored
            assert restored["active_cert"] == ready["active_cert"]
            assert restored["next_attempt_epoch"] == ready["next_attempt_epoch"]
            verify_h3(base / "ca.pem", tcp)
            assert current.resolve() == installed and ca.orders == orders
            ca.check_h3 = (tcp, base / "ca.pem")
            ready = renew_behind_lock(ca, base, tcp, request, current, restored)
            assert ca.orders == orders + 1 and current.resolve() != installed
            assert ready["generation"] == restored["generation"] + 1
            assert ready["active_cert"] != restored["active_cert"]
            assert ready["active_cert"] == "sha256:" + ca.issued.fingerprint(hashes.SHA256()).hex()
            verify_h3(base / "ca.pem", tcp, expected_leaf=ca.issued)
        with server(binary, base, ca, enabled=False) as (request, tcp):
            assert request()["next_attempt_epoch"] is None
            assert request()["active_cert"] == ready["active_cert"]
            verify_h3(base / "ca.pem", tcp)
            request("renew", 501)
            assert request()["active_cert"] == ready["active_cert"]
    finally:
        ca.shutdown()
        thread.join()


if __name__ == "__main__":
    if sys.argv[1] == "--activate":
        activate(sys.argv[2], sys.argv[3:])
    with TemporaryDirectory() as temp, HTTPServer((LOOPBACK, 0), Authority) as fixture:
        run(Path(sys.argv[1]).resolve(), Path(temp), fixture)
