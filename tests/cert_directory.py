"""Verify certificate provisioning and preservation through the Linux service entry point."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import socket
import ssl
import stat
import subprocess
import sys
import time


def snapshot(directory):
    result = {".": ("dir", stat.S_IMODE(directory.stat().st_mode))}
    for entry in directory.rglob("*"):
        name = str(entry.relative_to(directory))
        if entry.is_symlink():
            result[name] = ("link", os.readlink(entry))
        elif entry.is_file():
            result[name] = ("file", stat.S_IMODE(entry.stat().st_mode), sha256(entry.read_bytes()).digest())
        else:
            result[name] = ("dir", stat.S_IMODE(entry.stat().st_mode))
    return result


def run(binary):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE  # the fresh fixture is self-signed
    with TemporaryDirectory() as temp:
        base = Path(temp)
        directory = base / "certs"

        def command(tag, cert_dir, port=None):
            if port is None:
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
            config = base / f"service-{tag}.json"
            config.write_text(json.dumps({"port": port, "routes": []}))
            return [binary, "--config", str(config), "--cert-dir", str(cert_dir), "--max-requests", "1"], port

        def serve_once(args):
            cmd, port = args
            with subprocess.Popen(cmd, stderr=subprocess.PIPE) as proc:
                try:
                    for _ in range(120):
                        if proc.poll() is not None:
                            raise AssertionError(proc.stderr.read().decode(errors="replace"))
                        conn = HTTPSConnection("127.0.0.1", port, context=tls, timeout=2)
                        try:
                            conn.connect()
                            peer_cert = conn.sock.getpeercert(binary_form=True)
                            conn.request("GET", "/healthz")
                            response = conn.getresponse()
                            assert response.status == 200 and response.read() == b"ok"
                            assert proc.wait(timeout=5) == 0
                            return peer_cert
                        except ConnectionRefusedError:
                            time.sleep(0.05)
                        finally:
                            conn.close()
                    raise AssertionError("service did not become ready")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()

        # Two independent service starts must agree on the first published identity.
        with socket.socket() as left, socket.socket() as right:
            left.bind(("127.0.0.1", 0))
            right.bind(("127.0.0.1", 0))
            starts = [command(i, directory, sock.getsockname()[1]) for i, sock in enumerate((left, right))]
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.map(serve_once, starts)
        assert first == second
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        generations = list(directory.glob("gen-*"))
        assert len(generations) == 1
        assert stat.S_IMODE((generations[0] / "privkey.pem").stat().st_mode) == 0o600
        saved = snapshot(directory)
        assert serve_once(command("restart", directory)) == first
        assert snapshot(directory) == saved

        # Existing installations with the legacy root layout still serve their own pair.
        legacy = base / "legacy"
        legacy.mkdir()
        for name in ("fullchain.pem", "privkey.pem"):
            (legacy / name).write_bytes((generations[0] / name).read_bytes())
        legacy.chmod(0o750)
        for mode in (0o400, 0o640):
            (legacy / "privkey.pem").chmod(mode)
            before = snapshot(legacy)
            assert serve_once(command(f"legacy-{mode:o}", legacy)) == first
            assert snapshot(legacy) == before
        assert set(p.name for p in legacy.iterdir()) == {"fullchain.pem", "privkey.pem"}

        def must_preserve(case):
            before = snapshot(case)
            cmd, _ = command(case.name, case)
            result = subprocess.run(cmd, capture_output=True, timeout=6)
            assert result.returncode != 0, case.name
            assert snapshot(case) == before, case.name

        (legacy / "privkey.pem").chmod(0o644)
        must_preserve(legacy)

        for files in ((), ("fullchain.pem",), ("fullchain.pem", "privkey.pem")):
            interrupted = base / f"interrupted-{len(files)}"
            interrupted.mkdir(mode=0o700)
            (interrupted / ".save.lock").write_bytes(b"sluice: first certificate publication pending\n")
            orphan = interrupted / "gen-0000000000000001"
            orphan.mkdir(mode=0o700)
            for name in files:
                (orphan / name).write_bytes((generations[0] / name).read_bytes())
                (orphan / name).chmod(0o600)
            before = snapshot(orphan)
            recovered = serve_once(command(interrupted.name, interrupted))
            assert (interrupted / "current").readlink().name == "gen-0000000000000002"
            assert snapshot(orphan) == before
            assert (interrupted / ".save.lock").read_bytes() == b""
            assert serve_once(command(interrupted.name + "-restart", interrupted)) == recovered

        committed = base / "interrupted-after-publication"
        published = serve_once(command("before-journal-clear", committed))
        (committed / ".save.lock").write_bytes(b"sluice: first certificate publication pending\n")
        assert serve_once(command("finish-journal-clear", committed)) == published
        assert (committed / ".save.lock").read_bytes() == b""
        (committed / "current").unlink()
        must_preserve(committed)

        unmarked = base / "unmarked-generation"
        unmarked.mkdir()
        (unmarked / ".save.lock").touch()
        (unmarked / "gen-0000000000000001").mkdir()
        must_preserve(unmarked)

        for name in ("fullchain.pem", "privkey.pem", "operator-note"):
            case = base / ("partial-" + name)
            case.mkdir()
            (case / name).write_bytes(b"operator-owned")
            must_preserve(case)
        denied = base / "open-error"
        denied.mkdir()
        (denied / "fullchain.pem").write_bytes(b"operator-certificate")
        (denied / "privkey.pem").symlink_to("privkey.pem")
        must_preserve(denied)
        wrong_type = base / "wrong-key-type"
        wrong_type.mkdir()
        (wrong_type / "fullchain.pem").write_bytes(b"operator-certificate")
        (wrong_type / "privkey.pem").mkdir(mode=0o750)
        must_preserve(wrong_type)
        for name in ("fullchain.pem", "privkey.pem"):
            special = base / ("fifo-" + name)
            special.mkdir()
            if name == "privkey.pem":
                (special / "fullchain.pem").write_bytes(b"operator-certificate")
            os.mkfifo(special / name)
            must_preserve(special)
        invalid = base / "invalid-pair"
        invalid.mkdir()
        (invalid / "fullchain.pem").write_bytes(b"invalid operator certificate")
        (invalid / "privkey.pem").write_bytes(b"invalid operator key")
        (invalid / "privkey.pem").chmod(0o600)
        must_preserve(invalid)
        broken = base / "broken-generation"
        broken.mkdir()
        (broken / "current").symlink_to("gen-0000000000000001")
        must_preserve(broken)
    print("Fresh, concurrent, existing and failed certificate-directory starts passed.")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()))
