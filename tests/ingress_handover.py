"""Linux process handover on one supervisor-owned HTTPS listener.

Run with an H2-enabled sluice-server, Python h2 and openssl. --reuseport is an
observational control: a paused independent listener can strand new connections.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import hashlib
from http.client import HTTPConnection, HTTPException, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded

from cert_directory import snapshot
from managed_routes import upstream
from origin_queues import h2_events


HOST = "app.example.test"
IP = "127.0.0.1"
TOKEN = "handover-fixture"
AUTH = {"Authorization": "Bearer " + TOKEN}
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
HEX = frozenset("0123456789abcdef")


def is_hex(value, length):
    return isinstance(value, str) and len(value) == length and all(ch in HEX for ch in value)


def check_handover_fields(state, *, require_identity=False, revocation_version=None):
    assert "identity_sha256" in state, state
    ident = state["identity_sha256"]
    if require_identity:
        assert is_hex(ident, 64), state
    else:
        assert ident is None or is_hex(ident, 64), state
    assert "revocation_version" in state, state
    version = state["revocation_version"]
    assert type(version) is int and version >= 0, state
    if revocation_version is not None:
        assert version == revocation_version, state
    return state


def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/echo":
            self.send_response_only(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept_key(self.headers["Sec-WebSocket-Key"]))
            self.end_headers()
            self.close_connection = True
            while head := self.rfile.read(2):
                opcode, size = head
                assert opcode in (0x81, 0x88) and 128 <= size < 254
                mask = self.rfile.read(4)
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size - 128)))
                self.wfile.write(bytes([opcode, len(payload)]) + payload)
                if opcode == 0x88:
                    return
            return
        stream = self.path == "/stream"
        self.send_response_only(200)
        self.send_header("Content-Length", "12" if stream else "4")
        self.end_headers()
        if stream:
            self.wfile.write(b"before-")
            if self.server.finish.wait(25):
                self.wfile.write(b"after")
        else:
            self.wfile.write(b"live")


@contextmanager
def origin():
    with ThreadingHTTPServer((IP, 0), Handler) as server:
        server.finish = Event()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.finish.set()
            server.shutdown()
            thread.join()


def routes(port):
    return json.dumps({"routes": [dict(host=HOST, upstream_host=IP, upstream_port=port,
                                       allow_websocket=True, timeout_ms=30000, idle_timeout_ms=30000)]}).encode()


def identity(path):
    path.mkdir(mode=0o700)
    key, cert = path / "privkey.pem", path / "fullchain.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "2", "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE, timeout=10)
    key.chmod(0o600)
    return ssl.PEM_cert_to_DER_cert(cert.read_text()), cert.read_bytes() + key.read_bytes()


def listener(port, reuse):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if reuse:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind((IP, port))
    sock.listen(128)
    return sock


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


class Generation:
    def __init__(self, stack, binary, base, name, sock, paused=False, grace_ms=15000):
        self.path = base / (name + ".sock")
        self.socket_id = os.readlink(f"/proc/self/fd/{sock.fileno()}")
        cmd = [binary, "--port", str(sock.getsockname()[1]), "--admin-unix", str(self.path),
               "--admin-token-file", "seed/token", "--routes-file", "seed/routes.json",
               "--cert-dir", "seed/tls", "--drain-timeout-ms", str(grace_ms)]
        if paused:
            cmd.append("--start-paused")
        self.proc = subprocess.Popen([sys.executable, "-c", LAUNCH, str(sock.fileno()), *cmd],
                                     cwd=base, pass_fds=(sock.fileno(),))
        stack.callback(self.cleanup)
        for _ in range(200):
            assert self.proc.poll() is None, (name, self.proc.returncode)
            try:
                state = self.state()
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(.025)
        else:
            raise AssertionError(f"{name} admin listener never opened")
        assert stat.S_IMODE(self.path.stat().st_mode) == 0o600
        assert self.listening() and state["paused"] == paused and not state["draining"], state
        self.admin("/admin/health", expected=503 if paused else 200)
        self.admin("/admin/handover", auth=False, expected=401)

    def listening(self):
        try:
            return os.readlink(f"/proc/{self.proc.pid}/fd/3") == self.socket_id
        except FileNotFoundError:
            return False
        except PermissionError:
            # Linux can revoke /proc fd access while the child is exiting.
            # Retry until exit is confirmed or the drain check times out.
            return self.proc.poll() is None

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def admin(self, path, method="GET", body=b"", headers=None, expected=200, auth=True):
        with closing(HTTPConnection("localhost", timeout=4)) as conn:
            conn.sock = socket.socket(socket.AF_UNIX)
            conn.sock.settimeout(4)
            conn.sock.connect(str(self.path))
            conn.request(method, path, body, {**(AUTH if auth else {}), **(headers or {})})
            resp = conn.getresponse()
            data = resp.read()
            assert resp.status == expected, (self.path.name, path, resp.status, data[:200])
            return resp.headers, data

    def state(self):
        return json.loads(self.admin("/admin/handover")[1])

    def install(self, bundle):
        self.admin("/admin/sni/" + HOST, "PUT", bundle, {"Content-Type": "application/x-pem-file"})
        assert json.loads(self.admin("/admin/sni/" + HOST)[1])["present"]
        state = self.state()
        assert state["sni_host_count"] == 1
        check_handover_fields(state, require_identity=True)
        return state

    def publish(self, document):
        headers, _ = self.admin("/admin/routes")
        new, _ = self.admin("/admin/routes/apply", "POST", document, {
            "If-Match": headers["ETag"], "Idempotency-Key": "replay", "Content-Type": "application/json"})
        assert new["ETag"] != headers["ETag"]
        assert self.admin("/admin/routes")[1] == document
        state = self.state()
        assert state["routes_generation"] == new["ETag"].strip('"') and state["route_count"] == 1
        return state

    def revoke_sync(self, version, serial, expected=200, auth=True):
        _, data = self.admin(f"/admin/cluster/revoke-sync/{version}/{serial}", "POST",
                             expected=expected, auth=auth)
        if expected != 200:
            return data
        reply = json.loads(data)
        assert reply["applied_version"] == version, reply
        status = json.loads(self.admin("/admin/cluster/status")[1])
        assert status["revocation_version"] == version, status
        return check_handover_fields(self.state(), revocation_version=version)

    def activate(self, state, expected=200, auth=True, **overrides):
        guard = dict(routes_generation=state["routes_generation"], sni_generation=state["sni_generation"],
                     min_sni_hosts=1)
        guard.update(overrides)
        _, data = self.admin("/admin/activate", "POST", json.dumps(guard).encode(),
                             {"Content-Type": "application/json"}, expected, auth)
        if expected == 200:
            result = json.loads(data)
            assert result["paused"] is False, result
            check_handover_fields(result, require_identity=True,
                                  revocation_version=overrides.get("revocation_version"))
            if "identity_sha256" in overrides:
                assert result["identity_sha256"] == overrides["identity_sha256"], result
            self.admin("/admin/health")
            return result
        if expected != 409:
            assert self.state()["paused"]
            self.admin("/admin/health", expected=503)
        return None

    def activate_raw(self, body, expected=400, method="POST", auth=True):
        self.admin("/admin/activate", method, body,
                   {"Content-Type": "application/json"}, expected, auth)
        assert self.state()["paused"]
        self.admin("/admin/health", expected=503)

    def drain(self):
        self.admin("/admin/drain", "POST")
        for _ in range(200):
            if not self.listening():
                return
            time.sleep(.01)
        raise AssertionError("old generation retained its listener")

    def exited(self):
        assert self.proc.wait(timeout=8) == 0


def connect(port, cert, protocol="http/1.1", timeout=4):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Exact ephemeral leaf checked below.
    ctx.set_alpn_protocols([protocol])
    with socket.create_connection((IP, port), timeout=timeout) as tcp:
        sock = ctx.wrap_socket(tcp, server_hostname=HOST)
    assert sock.getpeercert(binary_form=True) == cert, "stale SNI leaf"
    assert sock.selected_alpn_protocol() == protocol
    return sock


def check_request(sock, expected=b"live"):
    sock.sendall(f"GET /probe HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
    with HTTPResponse(sock) as resp:
        resp.begin()
        result = resp.status, resp.read()
        assert result == (200, expected), result


def start_stream(sock):
    peer = H2Connection(config=H2Configuration(header_encoding="utf-8"))
    peer.initiate_connection()
    peer.send_headers(1, [(":method", "GET"), (":scheme", "https"), (":authority", HOST),
                          (":path", "/stream")], end_stream=True)
    sock.sendall(peer.data_to_send())
    events = h2_events(sock, peer)
    body = bytearray()
    status = None
    for event in events:
        if isinstance(event, ResponseReceived):
            status = dict(event.headers)[":status"]
        if isinstance(event, DataReceived):
            body.extend(event.data)
            if len(body) >= 7:
                assert status == "200" and body == b"before-"
                return events
        assert not isinstance(event, StreamEnded), "early HTTP/2 EOF"


def upgrade(sock):
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET /echo HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    with HTTPResponse(sock) as resp:
        resp.begin()
        assert resp.status == 101 and resp.headers["Sec-WebSocket-Accept"] == accept_key(key)


def echo(sock, payload, opcode=0x81):
    mask = os.urandom(4)
    sock.sendall(bytes([opcode, 128 + len(payload)]) + mask +
                 bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
    expected = bytes([opcode, len(payload)]) + payload
    result = bytearray()
    while len(result) < len(expected):
        data = sock.recv(len(expected) - len(result))
        assert data, "WebSocket closed during handover"
        result.extend(data)
    assert result == expected, result


@contextmanager
def probing(port, cert, reuse):
    stop = Event()
    started = [Event() for _ in range(4)]

    def worker(ready):
        passed, failures = 0, []
        while not stop.is_set():
            try:
                with connect(port, cert, timeout=1) as sock:
                    check_request(sock)
                passed += 1
            except (OSError, HTTPException, AssertionError) as error:
                failures.append(str(error) or type(error).__name__)
            ready.set()
            stop.wait(.01)
        return passed, failures

    with ThreadPoolExecutor(max_workers=len(started)) as pool:
        work = [pool.submit(worker, ready) for ready in started]
        try:
            assert all(ready.wait(6) for ready in started), "probes failed to start"
            yield
        finally:
            stop.set()
        results = [future.result() for future in work]
    passed = sum(count for count, _ in results)
    failures = [error for _, errors in results for error in errors]
    print(json.dumps(dict(mode="reuseport" if reuse else "shared", fresh_ok=passed,
                          fresh_failed=len(failures), sample_errors=failures[:5])), flush=True)
    if not reuse:
        assert not failures and passed >= len(started), failures[:5]


def run(binary, reuse):
    with ExitStack() as stack:
        base = Path(stack.enter_context(TemporaryDirectory()))
        seed = base / "seed"
        seed.mkdir(mode=0o700)
        old_cert, _ = identity(seed / "tls")
        cert, bundle = identity(base / "controller")
        stale_cert, stale_bundle = identity(base / "stale")
        assert len({old_cert, cert, stale_cert}) == 3
        seed_doc = routes(stack.enter_context(upstream("seed")))
        live = stack.enter_context(origin())
        document = routes(live.server_port)
        (seed / "routes.json").write_bytes(seed_doc)
        (seed / "token").write_text(TOKEN + "\n")
        (seed / "token").chmod(0o600)
        original = snapshot(seed)
        shared = stack.enter_context(listener(0, reuse))
        port = shared.getsockname()[1]

        def launch(name, paused=False, grace_ms=15000):
            # Only the shared case keeps the listening socket in the supervisor.
            # A spare reuseport reference would still receive connections on exit.
            sock = shared if not reuse or name == "A" else stack.enter_context(listener(port, True))
            try:
                return Generation(stack, binary, base, name, sock, paused, grace_ms)
            finally:
                if reuse:
                    sock.close()

        def fresh():
            with connect(port, cert) as sock:
                check_request(sock)

        a = launch("A")
        init_a = check_handover_fields(a.state(), revocation_version=0)
        assert init_a["sni_host_count"] == 0 and not init_a["routes_applied"]
        with connect(port, old_cert) as sock:
            check_request(sock, b"seed")
        after_sni = a.install(bundle)
        assert after_sni["identity_sha256"] != init_a["identity_sha256"]
        a.publish(document)
        a.revoke_sync(1, "701", auth=False, expected=401)
        a.revoke_sync(1, "701")
        a.revoke_sync(3, "703", expected=409)
        active = a.revoke_sync(2, "0x02be")
        assert active["routes_applied"] and active["route_count"] == 1 and active["sni_host_count"] == 1
        check_handover_fields(active, require_identity=True, revocation_version=2)
        fresh()
        with ExitStack() as traffic:
            h2 = traffic.enter_context(connect(port, cert, "h2"))
            events = start_stream(h2)
            ws = traffic.enter_context(connect(port, cert))
            upgrade(ws)
            echo(ws, b"before")
            with probing(port, cert, reuse):
                # An unsuccessful or partial replay never owns traffic. Kill
                # paused candidates mid-replay to exercise loss of the child
                # and its inherited listener reference while A keeps serving.
                failed = launch("failed", paused=True)
                assert (a.socket_id != failed.socket_id) == reuse
                failed.publish(document)
                failed.admin("/admin/sni/" + HOST, "PUT", b"invalid", expected=400)
                failed_state = failed.revoke_sync(1, "701")
                failed.activate(failed_state, expected=412)
                failed.activate(failed_state, identity_sha256=active["identity_sha256"],
                                revocation_version=active["revocation_version"], expected=412)
                failed.cleanup()
                assert failed.proc.poll() is not None and not failed.listening()
                assert a.listening() and a.state() == active
                fresh()
                echo(ws, b"survived")

                partial = launch("partial", paused=True)
                assert (a.socket_id != partial.socket_id) == reuse
                partial.install(bundle)
                partial.publish(document)
                partial_state = partial.revoke_sync(1, "701")
                assert partial_state["identity_sha256"] == active["identity_sha256"]
                partial.activate(partial_state, identity_sha256=active["identity_sha256"],
                                 revocation_version=active["revocation_version"], expected=412)
                assert partial.state() == partial_state
                partial.cleanup()
                assert partial.proc.poll() is not None and not partial.listening()
                assert a.listening() and a.state() == active
                fresh()
                echo(ws, b"survived-partial")

                b = launch("B", paused=True)
                assert (a.socket_id != b.socket_id) == reuse
                assert b.admin("/admin/routes")[1] == seed_doc
                b_init = check_handover_fields(b.state(), revocation_version=0)
                assert b_init["sni_host_count"] == 0 and not b_init["routes_applied"]
                # Install a different leaf for the same hostname first so counts
                # and generations match A while identity_sha256 disagrees.
                seed_state = b.install(stale_bundle)
                assert not seed_state["routes_applied"]
                b.activate(seed_state, expected=412)
                # The controller owns both publications. Verify A's readback
                # separately and replay the original bytes against B's own tag.
                assert a.admin("/admin/routes")[1] == document
                b_stale = check_handover_fields(b.publish(document), require_identity=True, revocation_version=0)
                assert b_stale["paused"] and b_stale["routes_applied"]
                # Reject activation before revocation replay catches up.
                b.activate(b_stale, identity_sha256=b_stale["identity_sha256"],
                           revocation_version=active["revocation_version"], expected=412)
                assert b.state() == b_stale
                b_rev1 = b.revoke_sync(1, "701")
                b.activate(b_rev1, identity_sha256=b_stale["identity_sha256"],
                           revocation_version=active["revocation_version"], expected=412)
                assert b.state() == b_rev1
                b_stale_synced = b.revoke_sync(2, "0x02be")
                assert b_stale_synced["route_count"] == active["route_count"] == 1
                assert b_stale_synced["sni_host_count"] == active["sni_host_count"] == 1
                assert b_stale_synced["sni_generation"] == active["sni_generation"]
                assert b_stale_synced["revocation_version"] == active["revocation_version"] == 2
                assert b_stale_synced["identity_sha256"] != active["identity_sha256"]
                b.activate(b_stale_synced, identity_sha256=active["identity_sha256"],
                           revocation_version=active["revocation_version"], expected=412)
                b.activate(b_stale_synced, identity_sha256=active["identity_sha256"], expected=412)
                assert b.state() == b_stale_synced and a.state() == active
                if not reuse:
                    fresh()

                # Recover by installing the expected leaf for the same host.
                replay = check_handover_fields(b.install(bundle), require_identity=True,
                                               revocation_version=active["revocation_version"])
                assert replay["paused"] and replay["routes_applied"] and replay["sni_host_count"] == 1
                assert replay["sni_generation"] == b_stale_synced["sni_generation"] + 1
                assert replay["identity_sha256"] == active["identity_sha256"]
                b.activate(replay, auth=False, expected=401)
                b.activate_raw(b"", method="GET", expected=405)
                b.admin("/admin/handover", "POST", expected=405)
                b.activate(replay, min_sni_hosts=0, expected=400)
                b.activate(replay, min_sni_hosts="1", expected=400)
                b.activate(replay, sni_generation=str(replay["sni_generation"]), expected=400)
                b.activate(replay, routes_generation="A" * 32, expected=400)
                routes_ascii_array = list(replay["routes_generation"].encode("ascii"))
                identity_ascii_array = list(active["identity_sha256"].encode("ascii"))
                b.activate(replay, routes_generation=routes_ascii_array, expected=400)
                b.activate(replay, routes_generation=routes_ascii_array,
                           identity_sha256=active["identity_sha256"],
                           revocation_version=active["revocation_version"], expected=400)
                b.activate(replay, identity_sha256=identity_ascii_array,
                           revocation_version=active["revocation_version"], expected=400)
                b.activate(replay, routes_generation=routes_ascii_array,
                           identity_sha256=identity_ascii_array,
                           revocation_version=active["revocation_version"], expected=400)
                b.activate(replay, extra=1, expected=400)
                for bad_identity in ("", "0" * 63, "0" * 65, "g" * 64, "A" * 64, 123, True, [], None, identity_ascii_array):
                    b.activate(replay, identity_sha256=bad_identity, expected=400)
                for bad_version in ("2", -1, 1.5, 1 << 64, True, [], None):
                    b.activate(replay, revocation_version=bad_version, expected=400)
                b.activate(replay, identity_sha256=None, revocation_version=None, expected=400)
                base_body = (
                    f'{{"routes_generation":"{replay["routes_generation"]}",'
                    f'"sni_generation":{replay["sni_generation"]},"min_sni_hosts":1'
                )
                for raw_bad in (
                    b"",
                    b"{}",
                    b"{",
                    (base_body + "} trailing").encode(),
                    (base_body + f',"identity_sha256":"{active["identity_sha256"]}",'
                     f'"identity_sha256":"{active["identity_sha256"]}"}}').encode(),
                    (base_body + ',"revocation_version":2,"revocation_version":2}').encode(),
                ):
                    b.activate_raw(raw_bad, expected=400)
                # Valid JSON string escapes remain accepted (reaching precondition check -> 412, not 400).
                esc_routes = f'\\u{ord(replay["routes_generation"][0]):04x}' + replay["routes_generation"][1:]
                esc_identity = f'\\u{ord(active["identity_sha256"][0]):04x}' + active["identity_sha256"][1:]
                b.activate_raw((
                    f'{{"routes_generation":"{esc_routes}",'
                    f'"sni_generation":{replay["sni_generation"]},"min_sni_hosts":1,'
                    f'"identity_sha256":"{esc_identity}",'
                    f'"revocation_version":{active["revocation_version"] + 1}}}'
                ).encode(), expected=412)
                b.activate(replay, min_sni_hosts=2, expected=412)
                b.activate(replay, routes_generation=active["routes_generation"], expected=412)
                b.activate(replay, sni_generation=replay["sni_generation"] + 1, expected=412)
                b.activate(replay, identity_sha256=b_stale["identity_sha256"],
                           revocation_version=active["revocation_version"], expected=412)
                b.activate(replay, identity_sha256=active["identity_sha256"],
                           revocation_version=active["revocation_version"] + 1, expected=412)
                b.activate(replay, identity_sha256=active["identity_sha256"],
                           revocation_version=active["revocation_version"] - 1, expected=412)
                b.activate(replay, revocation_version=0, expected=412)
                assert b.state() == replay and a.state() == active
                assert snapshot(seed) == original
                if not reuse:
                    fresh()
                    # Finish TLS while only A accepts. Delay the first HTTP
                    # request until A's copy of the listener has closed.
                    held = traffic.enter_context(connect(port, cert))
                b.activate(replay, identity_sha256=active["identity_sha256"],
                           revocation_version=active["revocation_version"])
                b.activate(replay, identity_sha256=active["identity_sha256"],
                           revocation_version=active["revocation_version"], expected=409)
                fresh()
                a.drain()
                assert a.proc.poll() is None and b.listening()
                if not reuse:
                    check_request(held)
                    held.close()
                fresh()
                echo(ws, b"draining")
                live.finish.set()
                tail = bytearray()
                for event in events:
                    if isinstance(event, DataReceived):
                        tail.extend(event.data)
                    if isinstance(event, StreamEnded):
                        break
                assert tail == b"after", tail
                h2.close()
                echo(ws, b"after")
                echo(ws, b"", opcode=0x88)
                ws.close()
                a.exited()
                fresh()
        assert snapshot(seed) == original
        # Legacy activation without identity_sha256 or revocation_version stays valid.
        c = launch("C", paused=True)
        assert (b.socket_id != c.socket_id) == reuse
        c.install(bundle)
        c_replay = check_handover_fields(c.publish(document), require_identity=True, revocation_version=0)
        assert c_replay["identity_sha256"] == active["identity_sha256"]
        c_activated = c.activate(c_replay)
        assert c_activated["identity_sha256"] == active["identity_sha256"]
        assert c_activated["revocation_version"] == 0
        c.activate(c_replay, expected=409)
        b.drain()
        b.exited()
        fresh()
        c.drain()
        c.exited()
        cold = launch("cold")
        assert cold.admin("/admin/routes")[1] == seed_doc
        cold_state = check_handover_fields(cold.state(), revocation_version=0)
        assert cold_state["sni_host_count"] == 0 and cold_state["identity_sha256"] == init_a["identity_sha256"]
        with connect(port, old_cert) as sock:
            check_request(sock, b"seed")
        cold.drain()
        cold.exited()
        if not reuse:
            # Never send a close frame. The tunnel's own 30s idle timeout
            # exceeds the process wait, so only the drain deadline can retire it.
            grace_ms = 1000
            deadline = launch("deadline", grace_ms=grace_ms)
            deadline.install(bundle)
            deadline.publish(document)
            with connect(port, cert) as ws:
                upgrade(ws)
                echo(ws, b"held-open")
                # The request precedes the server's own timer start. Allow
                # scheduling delays after expiry without an exact timing target.
                start = time.monotonic_ns()
                deadline.drain()
                deadline.exited()
                elapsed = time.monotonic_ns() - start
                assert elapsed >= grace_ms * 1_000_000, f"premature drain after {elapsed} ns"
                assert ws.recv(1) == b"", "tunnel still open after process exit"
                print(f"PASS held WebSocket drain ({elapsed / 1e6:.1f} ms)", flush=True)
        assert snapshot(seed) == original
        print("PASS handover, HTTP/2, WebSocket, cold restart", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--reuseport", action="store_true", help="observe independent listening sockets")
    args = parser.parse_args()
    run(str(args.binary.resolve()), args.reuseport)
