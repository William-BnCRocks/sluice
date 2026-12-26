"""Interoperability and refusal tests for the pure-Zig TLS client.

Usage: python3 tests/tls_client.py TLS_CLIENT_FIXTURE
(`zig build tls-client-test` passes the binary.)

Throwaway keys and certificates come from the `openssl` command. Well-behaved
servers are `openssl s_server` processes on ephemeral 127.0.0.1 ports, each
limited to one version, suite, key type or group. Hostile servers are Python
sockets that answer the ClientHello with hand-made bytes. No external network
and no trust store of the host is used.
"""
import hashlib
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time

HOST = "localhost"
WALL_SECONDS = 30


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=WALL_SECONDS).stdout


KEYS = {
    "p256": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
    "p384": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"],
    "rsa": ["-newkey", "rsa:2048"],
    "ed25519": ["-newkey", "ed25519"],
}
LEAF = ("subjectAltName=DNS:{san}\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
ISSUER = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"


class Pki:
    def __init__(self, work):
        self.work, self.serial = work, 1000
        for name in ("ca", "unrelated"):
            openssl("req", "-x509", "-new", *KEYS["p256"], "-nodes", "-keyout", work / f"{name}.key",
                    "-out", work / f"{name}.pem", "-days", "2", "-subj", f"/CN=tls-client {name}",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for key in KEYS:
            self.issue(key, key, "ca", LEAF.format(san=HOST))
        self.issue("othername", "p256", "ca", LEAF.format(san="other.tls-client.test"))
        self.issue("intermediate", "p256", "ca", ISSUER)
        self.issue("below", "p256", "intermediate", LEAF.format(san=HOST))

    def issue(self, name, key, issuer, extensions):
        path = lambda suffix: self.work / f"{name}.{suffix}"
        self.serial += 1
        path("ext").write_text(extensions)
        openssl("req", "-new", *KEYS[key], "-nodes", "-keyout", path("key"), "-out", path("csr"),
                "-subj", f"/CN=tls-client {name}")
        openssl("x509", "-req", "-in", path("csr"), "-CA", self.work / f"{issuer}.pem",
                "-CAkey", self.work / f"{issuer}.key", "-set_serial", self.serial, "-days", "2", "-sha256",
                "-extfile", path("ext"), "-out", path("pem"))

    def pin(self, name):
        pem = openssl("x509", "-in", self.work / f"{name}.pem", "-noout", "-pubkey")
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pem, check=True,
                             capture_output=True, timeout=WALL_SECONDS).stdout
        return hashlib.sha256(der).hexdigest()


class SServer:
    """`openssl s_server -www`, which reports the connection as its page. That
    mode ignores `-stateless`, so with that option this class answers instead.
    With `interactive` the test drives the server through `say`."""

    def __init__(self, work, leaf, *options, interactive=False):
        self.answers = "-stateless" in options
        command = ["openssl", "s_server", "-accept", "127.0.0.1:0", "-msg",
                   *([] if self.answers or interactive else ["-www"]),
                   "-cert", str(work / f"{leaf}.pem"), "-key", str(work / f"{leaf}.key"), *options]
        self.log = work / "s_server.log"
        self.file = open(self.log, "wb")
        self.process = subprocess.Popen(command, stdout=self.file, stderr=subprocess.STDOUT, stdin=subprocess.PIPE)
        self.answer = Thread(target=self._answer)

    def __enter__(self):
        deadline = time.monotonic() + WALL_SECONDS
        while time.monotonic() < deadline:
            found = re.search(rb"ACCEPT \S*:(\d+)", self.log.read_bytes())
            if found:
                self.port = int(found.group(1))
                if self.answers:
                    self.answer.start()
                return self
            if self.process.poll() is not None:
                break
            time.sleep(0.01)
        self.__exit__()
        raise AssertionError(f"s_server did not start: {self.log.read_text(errors='replace')}")

    def __exit__(self, *_):
        self.process.kill()
        self.process.wait(timeout=WALL_SECONDS)
        if self.answer.ident:
            self.answer.join(timeout=WALL_SECONDS)
        self.process.stdin.close()
        self.file.close()

    def _answer(self):
        while self.process.poll() is None:
            if b"GET / HTTP/1.1" in self.log.read_bytes():
                self.process.stdin.write(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nstateless")
                self.process.stdin.flush()
                return
            time.sleep(0.01)

    def summary(self):
        """The message log without its hex dumps."""
        return "\n".join(line for line in self.log.read_text(errors="replace").splitlines() if line[:4] in ("<<< ", ">>> "))

    def messages(self, name):
        return len(re.findall(rb"^(?:<<<|>>>) .*, " + name.encode() + rb"\r?$", self.log.read_bytes(), re.M))


    def wait(self, pattern, count=1):
        """Waits until the log has `count` matches and returns them all."""
        deadline = time.monotonic() + WALL_SECONDS
        while time.monotonic() < deadline:
            found = re.findall(pattern, self.log.read_bytes(), re.M)
            if len(found) >= count:
                return found
            time.sleep(0.002)
        raise AssertionError(f"s_server log lacks {count} of {pattern}: {self.summary()[-2000:]}")

    def say(self, line):
        """Sends one line, or runs the command `K` (KeyUpdate that requests an
        answer) or `k` (one that does not). s_server takes a command only at the
        start of a read, so this waits until it has written a record."""
        record = rb"^>>> .*, RecordHeader"
        before = len(re.findall(record, self.log.read_bytes(), re.M))
        self.process.stdin.write(line.encode() + b"\n")
        self.process.stdin.flush()
        self.wait(record, before + 1)

    def updates(self):
        """KeyUpdate messages received from the client."""
        return len(re.findall(rb"^<<< .*, KeyUpdate", self.log.read_bytes(), re.M))


class Hostile:
    """Accepts one connection and answers each ClientHello with the next
    reply. `records` holds the client's record types, `hellos` its ClientHellos."""

    def __init__(self, *replies):
        self.replies, self.records, self.hellos = replies, [], []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.settimeout(WALL_SECONDS)
        self.thread = Thread(target=self._run)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.thread.join(timeout=WALL_SECONDS)
        self.listener.close()
        assert not self.thread.is_alive(), "hostile server did not stop"

    def _run(self):
        try:
            conn, _ = self.listener.accept()
            with conn:
                conn.settimeout(WALL_SECONDS)
                stream = conn.makefile("rb")
                for reply in self.replies:
                    record = self._record(stream)
                    if record is None:
                        return
                    self.hellos.append(record[1])
                    conn.sendall(reply(record[1][39:71]))
                while self._record(stream):
                    pass
        except OSError:
            pass  # the client may reset a connection it gives up

    def _record(self, stream):
        header = stream.read(5)
        if len(header) < 5:
            return None
        body = stream.read(struct.unpack(">H", header[3:])[0])
        self.records.append(header[0])
        return header[0], body


def extension(kind, data):
    return struct.pack(">HH", kind, len(data)) + data


def server_hello(suite, extensions, random=b"\x5a" * 32):
    def reply(session_id):
        body = b"\x03\x03" + random + b"\x20" + session_id + struct.pack(">HBH", suite, 0, len(extensions)) + extensions
        message = b"\x02" + struct.pack(">I", len(body))[1:] + body
        return b"\x16\x03\x03" + struct.pack(">H", len(message)) + message
    return reply


RETRY = hashlib.sha256(b"HelloRetryRequest").digest()
AES_128_GCM, AES_256_GCM, ECDSA_AES_128 = 0x1301, 0x1302, 0xC02B
V13 = extension(43, b"\x03\x04")
P384, X25519 = 0x0018, 0x001D


def group(value):
    return extension(51, struct.pack(">H", value))


def cookie(data):
    return extension(44, struct.pack(">H", len(data)) + data)


def retry(extensions, suite=AES_128_GCM):
    return server_hello(suite, extensions, RETRY)


def main():
    fixture = os.path.abspath(sys.argv[1])
    checks = 0
    with TemporaryDirectory(prefix="tls-client-") as tmp:
        work = Path(tmp)
        pki = Pki(work)

        def client(mode, port, *options, ca="ca"):
            proc = subprocess.run([fixture, mode, "--ca", str(work / f"{ca}.pem"), *options, f"https://{HOST}:{port}/"],
                                  capture_output=True, timeout=WALL_SECONDS)
            first, _, body = proc.stdout.partition(b"\n")
            return first.decode(), body.decode(errors="replace"), proc.stderr.decode(errors="replace")

        def expect(label, got, line, *body):
            nonlocal checks
            assert got[0] == line and all(text in got[1] for text in body), (label, line, body, got)
            checks += 1
            print(f"{label}: {line}")

        # TLS 1.2 with each ECDSA suite and key, then RSA, which must keep working.
        for leaf in ("p256", "p384", "ed25519", "rsa"):
            kind = "RSA" if leaf == "rsa" else "ECDSA"
            for cipher in ("AES128-GCM-SHA256", "AES256-GCM-SHA384", "CHACHA20-POLY1305"):
                suite = f"ECDHE-{kind}-{cipher}"
                with SServer(work, leaf, "-tls1_2", "-cipher", suite) as server:
                    expect(f"TLS 1.2 {leaf} {suite}", client("fetch", server.port), "ok status=200", suite, "TLSv1.2")
        # Schemes name only the hash in TLS 1.2, so every pairing is legal.
        for leaf in ("p256", "p384"):
            for scheme in ("ECDSA+SHA256", "ECDSA+SHA384"):
                with SServer(work, leaf, "-tls1_2", "-sigalgs", scheme) as server:
                    expect(f"TLS 1.2 {leaf} {scheme}", client("fetch", server.port), "ok status=200", "TLSv1.2")
        for name in ("P-256", "P-384", "X25519"):
            with SServer(work, "p256", "-tls1_2", "-groups", name) as server:
                expect(f"TLS 1.2 over {name}", client("fetch", server.port), "ok status=200", "TLSv1.2")

        # TLS 1.3 with each key, suite and group. Only P-384 costs a retry.
        for leaf in ("p256", "p384", "ed25519", "rsa"):
            with SServer(work, leaf, "-tls1_3") as server:
                expect(f"TLS 1.3 {leaf}", client("fetch", server.port, "--tls13"), "ok status=200", "TLSv1.3")
        for name, hellos in (("X25519", 1), ("P-256", 1), ("P-384", 2)):
            for suite in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"):
                with SServer(work, "p256", "-tls1_3", "-groups", name, "-ciphersuites", suite) as server:
                    expect(f"TLS 1.3 {suite} over {name}", client("fetch", server.port), "ok status=200", suite)
                    assert server.messages("ClientHello") == hellos, (name, server.summary())
                    assert server.messages("ServerHello") == hellos, (name, server.summary())
        # A stateless server sends a cookie with its HelloRetryRequest.
        for options in ((), ("-groups", "P-384")):
            with SServer(work, "p256", "-tls1_3", "-stateless", *options) as server:
                expect(f"TLS 1.3 stateless retry {' '.join(options)}", client("fetch", server.port), "ok status=200", "stateless")
                assert server.messages("ClientHello") == 2, server.summary()

        # Key updates. The client answers `K` once, before its next data, and
        # `k` never; OpenSSL ends the connection if a record has the wrong key.
        def start(mode, port, *options):
            return subprocess.Popen([fixture, mode, "--ca", str(work / "ca.pem"), *options, f"https://{HOST}:{port}/"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def finish(process):
            stdout, stderr = process.communicate(timeout=WALL_SECONDS)
            first, _, body = stdout.partition(b"\n")
            return first.decode(), body.decode(errors="replace"), stderr.decode(errors="replace")

        connected = rb"^CIPHER is "
        for suite in ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"):
            options = ("-tls1_3", "-ciphersuites", suite)
            with SServer(work, "p256", *options, interactive=True) as server, start("echo", server.port) as process:
                server.wait(connected)
                commands, answers = ("K", "k", "", "KKK", "kK", "Kk"), 0
                for n in range(24):
                    for command in commands[n % len(commands)]:
                        server.say(command)
                    server.say(f"{n}")
                    server.wait(rb"<%d>\n" % n)
                    answers += "K" in commands[n % len(commands)]
                    assert server.updates() == answers, (suite, n, answers, server.summary()[-2000:])
                server.say("end")
                expect(f"key updates over {suite}", finish(process), "ok lines=24")
            # One task writes while another reads the requests.
            with SServer(work, "p256", *options, interactive=True) as server, start("duplex", server.port) as process:
                server.wait(connected)
                for n in range(50):
                    server.say("Kk"[n % 3 == 2])
                    server.say(f"{n}")
                server.say("end")
                got = finish(process)
                sent = int(got[0].rpartition("=")[2])
                expect(f"key updates in both directions over {suite}", got, f"ok lines=50 sent={sent}")
                received = server.wait(rb"<(\d+)>\n", sent)
                assert [int(n) for n in received] == list(range(sent)), (suite, received[-5:], sent)
                assert 0 < server.updates() <= 34, server.updates()
            # `fetch` seals upload records itself and watches for input meanwhile.
            # The newline keeps the message log at the start of a line.
            block, blocks = b"~" * 32767 + b"\n", 12
            with SServer(work, "p256", *options, interactive=True) as server, \
                    start("fetch", server.port, "--upload", str(len(block) * blocks)) as process:
                for n in range(blocks):
                    process.stdin.write(block)
                    process.stdin.flush()
                    server.wait(rb"~", (len(block) - 1) * (n + 1))
                    # The answer leaves at the latest with the second block after
                    # the request: the client may already wait for the first.
                    if n % 3 == 0:
                        server.say("K")
                    elif n % 3 == 2:
                        assert server.updates() == n // 3 + 1, (suite, n, server.updates())
                body = "0123456789" * 200
                server.say(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body) * 2 + 2}\r\n\r\n{body}")
                server.say("K")
                server.say(body)
                expect(f"key updates during an upload over {suite}", finish(process), "ok status=200", f"{body}\n{body}\n")

        # Version floor.
        with SServer(work, "p256", "-tls1_2") as server:
            expect("TLS 1.2 server below the floor", client("fetch", server.port, "--tls13"), "error TlsAlert")
        with SServer(work, "p256") as server:
            expect("a server with both versions", client("open", server.port), "ok version=tls_1_3 protocol=none")

        # Application protocols, in both versions.
        for version in ("-tls1_2", "-tls1_3"):
            name = {"-tls1_2": "tls_1_2", "-tls1_3": "tls_1_3"}[version]
            with SServer(work, "p256", version, "-alpn", "http/1.1,h2") as server:
                expect(f"ALPN {version} server order", client("open", server.port, "--alpn", "h2x,http/1.1"),
                       f"ok version={name} protocol=http/1.1", "200 ok")
                expect(f"ALPN {version} not offered", client("open", server.port),
                       f"ok version={name} protocol=none", "200 ok")
                expect(f"ALPN {version} fetch", client("fetch", server.port), "ok status=200")
            with SServer(work, "p256", version, "-alpn", "h3") as server:
                expect(f"ALPN {version} no overlap", client("open", server.port, "--alpn", "h2,http/1.1"), "error TlsAlert")
            with SServer(work, "p256", version) as server:
                expect(f"ALPN {version} ignored", client("open", server.port, "--alpn", "h2,http/1.1"),
                       f"ok version={name} protocol=none", "200 ok")

        # Pins add to path and name checks and replace neither.
        with SServer(work, "below", "-cert_chain", str(work / "intermediate.pem")) as server:
            right, wrong = ("--pin", pki.pin("below")), ("--pin", "00" * 32)
            expect("pinned leaf", client("fetch", server.port, *right, "--tls13"), "ok status=200")
            expect("one of two pins", client("fetch", server.port, *wrong, *right), "ok status=200")
            expect("wrong pin", client("fetch", server.port, *wrong), "error SpkiPinMismatch")
            for issuer in ("intermediate", "ca"):
                expect(f"pin of the {issuer} key", client("fetch", server.port, "--pin", pki.pin(issuer)),
                       "error SpkiPinMismatch")
            expect("right pin, unrelated CA", client("fetch", server.port, *right, ca="unrelated"),
                   "error TlsCertificateNotVerified")
            expect("wrong pin, unrelated CA", client("fetch", server.port, *wrong, ca="unrelated"),
                   "error TlsCertificateNotVerified")
        with SServer(work, "othername") as server:
            expect("right pin, other host name", client("fetch", server.port, "--pin", pki.pin("othername")),
                   "error CertificateHostMismatch")
        with SServer(work, "p256", "-tls1_2") as server:
            expect("wrong pin over TLS 1.2", client("fetch", server.port, "--pin", "00" * 32), "error SpkiPinMismatch")

        # Hostile hellos. The client sends nothing after giving up.
        good = retry(V13 + group(P384))
        h2 = extension(16, b"\x00\x03\x02h2")
        downgrade = lambda last: b"\x5a" * 24 + b"DOWNGRD" + last
        for label, replies, error, hellos in [
            ("retry that changes nothing", [retry(V13)], "TlsIllegalParameter", 1),
            ("retry for a group already sent", [retry(V13 + group(X25519))], "TlsIllegalParameter", 1),
            ("retry for a group not offered", [retry(V13 + group(0x0019))], "TlsIllegalParameter", 1),
            ("retry with an oversized cookie", [retry(V13 + cookie(b"c" * 5000))], "TlsIllegalParameter", 1),
            ("retry with an empty cookie", [retry(V13 + cookie(b""))], "TlsDecodeError", 1),
            ("second retry", [good, retry(V13 + cookie(b"again"))], "TlsUnexpectedMessage", 2),
            ("suite changed after a retry", [good, server_hello(AES_256_GCM, V13 + extension(51, struct.pack(">HH", P384, 97) + b"\x04" * 97))],
             "TlsIllegalParameter", 2),
            ("TLS 1.2 after a retry", [good, server_hello(ECDSA_AES_128, b"")], "TlsIllegalParameter", 2),
            ("unsolicited protocol", [server_hello(ECDSA_AES_128, h2)], "TlsAlpnMismatch", 1),
            ("protocol in a TLS 1.3 ServerHello", [server_hello(AES_128_GCM, V13 + h2)], "TlsIllegalParameter", 1),
            ("downgrade mark for TLS 1.2", [server_hello(ECDSA_AES_128, b"", downgrade(b"\x01"))], "TlsIllegalParameter", 1),
            ("downgrade mark for TLS 1.1", [server_hello(ECDSA_AES_128, b"", downgrade(b"\x00"))], "TlsIllegalParameter", 1),
        ]:
            with Hostile(*replies) as server:
                expect(label, client("fetch", server.port), f"error {error}")
            assert server.records == [22] * hellos, (label, server.records)
            # `fetch` offers exactly HTTP/1.1, also in the second ClientHello.
            assert all(extension(16, b"\x00\x09\x08http/1.1") in hello for hello in server.hellos), label
        with Hostile(server_hello(ECDSA_AES_128, b"")) as server:
            expect("TLS 1.2 forced below the floor", client("fetch", server.port, "--tls13"), "error TlsVersionBelowMinimum")
    print(f"tls_client: all {checks} checks passed")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as err:
        print(f"tls_client: FAILED: {err}", file=sys.stderr)
        sys.exit(1)
