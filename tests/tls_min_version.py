"""TCP TLS minimum version on the HTTPS listener.

The default and an explicit 1.3 floor refuse TLS 1.2 from a real OpenSSL
client. An opt-in 1.2 floor accepts TLS 1.2 with only curated ECDHE AEAD
suites, keeps TLS 1.3, and keeps the floor through SNI installation,
certificate rotation, client certificates and a managed handover. Handover
identity separates generations whose floors differ.

By default both h2 and http/1.1 must negotiate ALPN. Use --tls-only for
-Dprofile=tls builds that serve HTTP/1.1 without ALPN.

Run with a TLS-enabled sluice-server and openssl. Standard library only.
"""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection, HTTPResponse
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from managed_routes import upstream


HOST = "app.example.test"
IP = "127.0.0.1"
TOKEN = "tls-floor-fixture"
AUTH = {"Authorization": "Bearer " + TOKEN}
CURATED = {
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
}
VERSIONS = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}

# Run dup2 in a separate interpreter, never preexec_fn in the threaded supervisor.
LAUNCH = """
import os, sys
fd = int(sys.argv[1])
if fd != 3:
    os.dup2(fd, 3, inheritable=True)
    os.close(fd)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1", LISTEN_FDNAMES="https")
os.execv(sys.argv[2], sys.argv[2:])
"""


def issue(path, host=HOST):
    path.mkdir(mode=0o700)
    key, cert = path / "privkey.pem", path / "fullchain.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "2", "-subj", "/CN=" + host, "-addext", "subjectAltName=DNS:" + host,
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE, timeout=10)
    key.chmod(0o600)
    return ssl.PEM_cert_to_DER_cert(cert.read_text()), cert.read_bytes() + key.read_bytes()


def free_port():
    with socket.socket() as sock:
        sock.bind((IP, 0))
        return sock.getsockname()[1]


def tls_connect(port, version, *, host=HOST, alpn="http/1.1", tls_only=False, client_cert=None, ciphers=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Leaves are compared byte for byte by callers.
    ctx.minimum_version = ctx.maximum_version = VERSIONS[version]
    ctx.set_alpn_protocols([alpn])
    if ciphers:
        ctx.set_ciphers(ciphers)
    if client_cert:
        ctx.load_cert_chain(*client_cert)
    with socket.create_connection((IP, port), timeout=4) as tcp:
        sock = ctx.wrap_socket(tcp, server_hostname=host)
    assert sock.version() == "TLSv" + version, sock.version()
    selected = sock.selected_alpn_protocol()
    assert selected == alpn or (tls_only and alpn == "http/1.1" and selected is None), (alpn, selected)
    if version == "1.2":
        assert sock.cipher()[0] in CURATED, sock.cipher()
    return sock


def refused(port, version, **kwargs):
    try:
        sock = tls_connect(port, version, **kwargs)
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
        return True
    # A TLS 1.3 client-certificate rejection arrives after the handshake.
    with sock:
        try:
            sock.sendall(f"GET /probe HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
            return sock.recv(1) == b""
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
            return True


def fetch(port, version, expected=b"live", **kwargs):
    with tls_connect(port, version, **kwargs) as sock:
        cert = sock.getpeercert(binary_form=True)
        sock.sendall(f"GET /probe HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
        with HTTPResponse(sock) as resp:
            resp.begin()
            result = resp.status, resp.read()
    assert result == (200, expected), result
    return cert


def leaf(port, version, **kwargs):
    with tls_connect(port, version, **kwargs) as sock:
        return sock.getpeercert(binary_form=True)


def s_client(port, *flags, host=HOST):
    result = subprocess.run(["openssl", "s_client", "-connect", f"{IP}:{port}", "-servername", host,
                             "-alpn", "http/1.1", "-brief", *flags],
                            input=b"", capture_output=True, timeout=10)
    return result.returncode, (result.stdout + result.stderr).decode(errors="replace")


def openssl_accepts_tls12(port, cipher=None, host=HOST):
    code, out = s_client(port, "-tls1_2", *(["-cipher", cipher] if cipher else []), host=host)
    accepted = code == 0 and "Protocol version: TLSv1.2" in out
    if accepted:
        suite = next(line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("Ciphersuite:"))
        assert suite in CURATED, out
    else:
        assert code != 0, out
    return accepted


class Server:
    def __init__(self, stack, binary, base, name, floor=None, sock=None, paused=False, extra=()):
        self.name = name
        self.path = base / (name + ".sock")
        self.port = sock.getsockname()[1] if sock else free_port()
        cmd = [binary, "--port", str(self.port), "--admin-unix", str(self.path),
               "--admin-token-file", str(base / "token"), "--routes-file", str(base / "routes.json"),
               "--drain-timeout-ms", "8000", *extra]
        if floor:
            cmd += ["--tls-min-version", floor]
        if paused:
            cmd.append("--start-paused")
        self.socket_id = None
        if sock:
            self.socket_id = os.readlink(f"/proc/self/fd/{sock.fileno()}")
            cmd = [sys.executable, "-c", LAUNCH, str(sock.fileno()), *cmd]
        self.log = base / (name + ".log")
        with open(self.log, "wb") as log:
            self.proc = subprocess.Popen(cmd, cwd=base, pass_fds=(sock.fileno(),) if sock else (),
                                         stdout=subprocess.DEVNULL, stderr=log)
        stack.callback(self.cleanup)
        for _ in range(400):
            assert self.proc.poll() is None, (name, self.proc.returncode, self.log.read_bytes()[-800:])
            try:
                state = self.state()
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.025)
        else:
            raise AssertionError(f"{name} admin listener never opened")
        assert state["paused"] == paused, state

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def admin(self, path, method="GET", body=b"", headers=None, expected=200):
        with closing(HTTPConnection("localhost", timeout=4)) as conn:
            conn.sock = socket.socket(socket.AF_UNIX)
            conn.sock.settimeout(4)
            conn.sock.connect(str(self.path))
            conn.request(method, path, body, {**AUTH, **(headers or {})})
            resp = conn.getresponse()
            data = resp.read()
            assert resp.status == expected, (self.name, path, resp.status, data[:200])
            return resp.headers, data

    def state(self):
        return json.loads(self.admin("/admin/handover")[1])

    def install(self, bundle, host=HOST):
        self.admin("/admin/sni/" + host, "PUT", bundle, {"Content-Type": "application/x-pem-file"})
        return self.state()

    def publish(self, document):
        headers, _ = self.admin("/admin/routes")
        self.admin("/admin/routes/apply", "POST", document, {
            "If-Match": headers["ETag"], "Idempotency-Key": "floor", "Content-Type": "application/json"})
        return self.state()

    def activate(self, state, identity, expected=200):
        guard = dict(routes_generation=state["routes_generation"], sni_generation=state["sni_generation"],
                     min_sni_hosts=1, identity_sha256=identity)
        _, data = self.admin("/admin/activate", "POST", json.dumps(guard).encode(),
                             {"Content-Type": "application/json"}, expected)
        return json.loads(data)

    def listening(self):
        try:
            return os.readlink(f"/proc/{self.proc.pid}/fd/3") == self.socket_id
        except (FileNotFoundError, PermissionError):
            return False

    def drain(self):
        self.admin("/admin/drain", "POST")
        for _ in range(400):
            if not self.listening():
                break
            time.sleep(.01)
        else:
            raise AssertionError(f"{self.name} retained its listener")
        assert self.proc.wait(timeout=10) == 0


def check_cli(binary):
    help_text = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=10).stderr
    assert "--tls-min-version <1.2|1.3>" in help_text, help_text
    for args, error in [(["1.1"], "InvalidTlsMinVersion"), (["1.0"], "InvalidTlsMinVersion"),
                        (["1.4"], "InvalidTlsMinVersion"), (["tls1.2"], "InvalidTlsMinVersion"),
                        ([""], "InvalidTlsMinVersion"), (["1.2.0"], "InvalidTlsMinVersion"),
                        (["--port"], "InvalidTlsMinVersion"), ([], "MissingTlsMinVersion")]:
        probe = subprocess.run([binary, "--port", str(free_port()), "--tls-min-version", *args],
                               capture_output=True, text=True, timeout=10)
        assert probe.returncode != 0 and error in probe.stderr, (args, probe.returncode, probe.stderr[-400:])
        assert "listening on" not in probe.stderr, probe.stderr
    print("PASS invalid --tls-min-version values are refused before listening", flush=True)


def check_floors(stack, binary, base, bundles, document, tls_only):
    """Default and explicit 1.3 refuse TLS 1.2; opt-in 1.2 accepts it and keeps TLS 1.3."""
    protocols = ("http/1.1",) if tls_only else ("h2", "http/1.1")
    (cert_a, bundle_a), (cert_b, bundle_b) = bundles
    servers = {floor: Server(stack, binary, base, "floor-" + (floor or "default"), floor,
                             extra=("--cert-dir", str(base / "tls")))
               for floor in (None, "1.3", "1.2")}
    states = {}
    for floor, server in servers.items():
        states[floor] = server.state()["identity_sha256"]
        server.install(bundle_a)
        server.publish(document)
        for alpn in protocols:
            assert leaf(server.port, "1.3", alpn=alpn, tls_only=tls_only) == cert_a
        fetch(server.port, "1.3", tls_only=tls_only)
        if floor == "1.2":
            assert openssl_accepts_tls12(server.port)
            for alpn in protocols:
                assert leaf(server.port, "1.2", alpn=alpn, tls_only=tls_only) == cert_a
            assert fetch(server.port, "1.2", tls_only=tls_only) == cert_a
            assert openssl_accepts_tls12(server.port, "ECDHE-ECDSA-CHACHA20-POLY1305")
            for weak in ("ECDHE-ECDSA-AES128-SHA", "ECDHE-ECDSA-AES128-SHA256", "ECDHE-ECDSA-AES256-SHA384"):
                assert not openssl_accepts_tls12(server.port, weak), weak
                assert refused(server.port, "1.2", ciphers=weak, tls_only=tls_only), weak
        else:
            assert not openssl_accepts_tls12(server.port)
            assert refused(server.port, "1.2", tls_only=tls_only)
            assert refused(server.port, "1.2", host="other.example.test", tls_only=tls_only)
    print("PASS default and explicit 1.3 refuse TLS 1.2; opt-in 1.2 accepts TLS 1.2 and 1.3", flush=True)

    # Identity: default and explicit 1.3 match exactly; a 1.2 floor never does.
    assert states[None] == states["1.3"] != states["1.2"], states
    after = {floor: server.state()["identity_sha256"] for floor, server in servers.items()}
    assert after[None] == after["1.3"] != after["1.2"], after

    # SNI rotation keeps each floor.
    for floor, server in servers.items():
        server.install(bundle_b)
        assert leaf(server.port, "1.3", tls_only=tls_only) == cert_b
        if floor == "1.2":
            assert fetch(server.port, "1.2", tls_only=tls_only) == cert_b
            assert openssl_accepts_tls12(server.port)
        else:
            assert refused(server.port, "1.2", tls_only=tls_only) and not openssl_accepts_tls12(server.port)
    rotated = {floor: server.state()["identity_sha256"] for floor, server in servers.items()}
    assert rotated[None] == rotated["1.3"] != rotated["1.2"] and rotated["1.2"] != after["1.2"], rotated
    for server in servers.values():
        server.drain()
    print("PASS SNI install and rotation keep the floor; identity separates floors only", flush=True)


def check_mtls(stack, binary, base, tls_only):
    for floor in (None, "1.2"):
        chain = base / ("mtls-" + (floor or "default"))
        chain.mkdir(mode=0o700)
        server = Server(stack, binary, base, chain.name, floor, extra=("--mtls-dir", str(chain)))
        client = (chain / "client.crt", chain / "client.key")
        fetch(server.port, "1.3", b"seed", host="localhost", client_cert=client, tls_only=tls_only)
        assert refused(server.port, "1.3", host="localhost", tls_only=tls_only)
        if floor == "1.2":
            fetch(server.port, "1.2", b"seed", host="localhost", client_cert=client, tls_only=tls_only)
            assert refused(server.port, "1.2", host="localhost", tls_only=tls_only)
            code, out = s_client(server.port, "-tls1_2", "-cert", str(client[0]), "-cert_chain", str(client[0]),
                                 "-key", str(client[1]), host="localhost")
            assert code == 0 and "Protocol version: TLSv1.2" in out, out
        else:
            assert refused(server.port, "1.2", host="localhost", client_cert=client, tls_only=tls_only)
        server.drain()
    print("PASS client certificates keep the floor", flush=True)


def check_handover(stack, binary, base, bundle, document, tls_only):
    shared = socket.socket()
    stack.callback(shared.close)
    shared.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    shared.bind((IP, 0))
    shared.listen(128)
    port = shared.getsockname()[1]
    tls = ("--cert-dir", str(base / "tls"))

    a = Server(stack, binary, base, "A", "1.2", sock=shared, extra=tls)
    a.install(bundle)
    active = a.publish(document)
    fetch(port, "1.2", tls_only=tls_only)

    b = Server(stack, binary, base, "B", "1.2", sock=shared, paused=True, extra=tls)
    b.install(bundle)
    b_state = b.publish(document)
    assert b_state["identity_sha256"] == active["identity_sha256"], (b_state, active)

    # A default-floor candidate with the same certificates measures differently and cannot take over.
    c = Server(stack, binary, base, "C", sock=shared, paused=True, extra=tls)
    c.install(bundle)
    c_state = c.publish(document)
    assert c_state["identity_sha256"] != active["identity_sha256"], c_state
    assert c.activate(c_state, active["identity_sha256"], expected=412) == {"error": "stale_generation"}
    assert c.state()["paused"]
    c.cleanup()

    result = b.activate(b_state, active["identity_sha256"])
    assert result["paused"] is False and result["identity_sha256"] == active["identity_sha256"], result
    a.drain()
    for _ in range(3):
        fetch(port, "1.2", tls_only=tls_only)
        fetch(port, "1.3", tls_only=tls_only)
    code, out = s_client(port, "-tls1_2")
    assert code == 0 and "Protocol version: TLSv1.2" in out, out
    b.drain()
    print("PASS managed handover keeps a 1.2 floor and rejects a candidate with another floor", flush=True)


def run(binary, tls_only=False):
    check_cli(binary)
    with ExitStack() as stack:
        base = Path(stack.enter_context(TemporaryDirectory()))
        issue(base / "tls", "localhost")
        bundles = [issue(base / name) for name in ("leaf-a", "leaf-b")]
        live = stack.enter_context(upstream("live"))
        document = json.dumps({"routes": [dict(host=HOST, upstream_host=IP, upstream_port=live)]}).encode()
        seed = stack.enter_context(upstream("seed"))
        (base / "routes.json").write_bytes(
            json.dumps({"routes": [dict(host=HOST, upstream_host=IP, upstream_port=seed)]}).encode())
        (base / "token").write_text(TOKEN + "\n")
        (base / "token").chmod(0o600)
        tls_before = sorted((p.name, p.read_bytes()) for p in (base / "tls").iterdir())
        check_floors(stack, binary, base, bundles, document, tls_only)
        check_mtls(stack, binary, base, tls_only)
        check_handover(stack, binary, base, bundles[0][1], document, tls_only)
        assert sorted((p.name, p.read_bytes()) for p in (base / "tls").iterdir()) == tls_before
    print("PASS TLS minimum version", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--tls-only", action="store_true", help="skip h2 probes and allow HTTP/1.1 without ALPN")
    args = parser.parse_args()
    run(str(args.binary.resolve()), args.tls_only)
