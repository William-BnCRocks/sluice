"""Static CORS wire and browser-cache checks for a TLS-enabled sluice-server."""
import argparse
from contextlib import contextmanager
from email.parser import BytesHeaderParser
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time


PAYLOAD = b"static data\n" * 1024
CORS_FIELDS = {"access-control-allow-origin", "access-control-allow-methods", "access-control-allow-headers"}


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


@contextmanager
def service(binary, directory, origin, *, routes=None):
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    token_dir = TemporaryDirectory()
    token_file = Path(token_dir.name) / "admin.token"
    token_file.write_text("fixture\n")
    os.chmod(token_file, 0o600)
    args = [binary, "--port", str(port), "--admin-token-file", str(token_file)]
    if routes is not None:
        args.extend(["--static-root", str(directory), "--routes-file", str(routes)])
    elif directory is not None:
        args.extend(["--static-dir", str(directory)])
    if origin is not None:
        args.extend(["--cors-origin", origin])
    proc = subprocess.Popen(args)
    try:
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError(f"server exited with {proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise RuntimeError("server did not start")
        yield port
    finally:
        stop(proc)
        token_dir.cleanup()


def startup_failure(binary, *args):
    completed = subprocess.run([binary, "--port", "0", *args], capture_output=True, timeout=10)
    assert completed.returncode != 0, completed
    return completed.stderr.decode()


def origin_limit(binary):
    help_text = subprocess.run([binary, "--help"], capture_output=True, timeout=10).stderr.decode()
    return int(re.search(r"--cors-origin .* at most (\d+) bytes", help_text).group(1))


def check_startup(binary, limit):
    """Startup checks need no listener, so they also run on builds without TLS."""
    longest = "https://" + "a" * (limit - len("https://"))
    completed = subprocess.run([binary, "--cors-origin", longest, "--help"], capture_output=True, timeout=10)
    assert completed.returncode == 0, completed
    message = startup_failure(binary, "--cors-origin", longest + "a")
    assert f"--cors-origin is {limit + 1} bytes; the limit is {limit}" in message, message
    assert "CorsOriginTooLong" in message, message
    assert "MissingCorsOrigin" in startup_failure(binary, "--cors-origin")
    assert "MissingCorsOrigin" in startup_failure(binary, "--cors-origin", "--h3-once")
    assert "MissingCorsOrigin" in startup_failure(binary, "--cors-origin", "-h")
    assert "InvalidCorsOrigin" in startup_failure(binary, "--cors-origin", "https://app.example extra")


def browser_preflight(origin):
    """Fields a current desktop browser sends on a same-site credentialed preflight."""
    return (
        "Accept: */*",
        "Accept-Encoding: gzip, deflate, br, zstd",
        "Accept-Language: en-US,en;q=0.9",
        "Access-Control-Request-Headers: authorization",
        "Access-Control-Request-Method: POST",
        "Origin: " + origin,
        "Priority: u=1, i",
        "Referer: " + origin + "/",
        'Sec-CH-UA: "Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
        "Sec-CH-UA-Mobile: ?0",
        'Sec-CH-UA-Platform: "Windows"',
        "Sec-Fetch-Dest: empty",
        "Sec-Fetch-Mode: cors",
        "Sec-Fetch-Site: same-site",
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    )


def wire(port, version, directory, path="/static/file", method="GET", headers=()):
    dump = directory / "headers"
    body = directory / "body"
    body.write_bytes(b"")  # curl can leave its output file untouched for a 304.
    args = ["curl", "--http" + version, "-ksS", "--max-time", "8", "-D", str(dump),
            "-o", str(body), "-w", "%{http_version} %{http_code}"]
    args.extend(["--head"] if method == "HEAD" else ["-X", method])
    for header in headers:
        args.extend(["-H", header])
    negotiated, status = subprocess.check_output([*args, f"https://127.0.0.1:{port}{path}"]).decode().split()
    assert negotiated == version, (negotiated, version)
    fields = BytesHeaderParser().parsebytes(dump.read_bytes().split(b"\n", 1)[1])
    return int(status), fields, body.read_bytes()


def check_headers(fields, allowed, vary):
    assert fields.get_all("Access-Control-Allow-Origin", []) == ([] if allowed is None else [allowed]), fields
    tokens = [token.strip().lower() for value in fields.get_all("Vary", []) for token in value.split(",")]
    assert tokens.count("origin") == int(vary), fields


def check_wire(binary, directory, http1_only):
    versions = ("1.1",) if http1_only else ("1.1", "2")
    allowed = "https://app.example"
    origin = "Origin: " + allowed
    limit_data = bytes(range(256)) * 256
    (directory / "at-limit").write_bytes(limit_data)
    (directory / "over-limit").write_bytes(limit_data + b"x")
    with service(binary, directory, allowed) as port:
        for version in versions:
            def get(**kwargs):
                return wire(port, version, directory, **kwargs)

            status, fields, data = get()
            assert (status, data) == (200, PAYLOAD)
            check_headers(fields, None, True)
            etag = fields["ETag"]
            assert etag
            status, fields, _ = get(method="HEAD", path="/static/file?rev=2", headers=(origin, "Range: bytes=2-5"))
            assert status == 200 and fields["ETag"] == etag
            assert fields.get_all("Content-Length") == [str(len(PAYLOAD))], fields
            assert "Content-Range" not in fields
            check_headers(fields, allowed, True)
            cases = [
                ("/static/file", ("Range: bytes=2-5", 'If-Range: "stale"'), 200, PAYLOAD),
                ("/static/file", ("Range: bytes=2-5", "If-Range: " + etag), 200, PAYLOAD),
                ("/static/file", (), 200, PAYLOAD),
                ("/static/file", ("Range: bytes=2-5",), 206, PAYLOAD[2:6]),
                ("/static/file", ("If-None-Match: " + etag,), 304, b""),
                ("/static/missing", (), 404, b"not found"),
                ("/static/", (), 400, b"invalid static"),
                ("/static/at-limit", (), 200, limit_data),
                ("/static/over-limit", (), 413, b"static file too large"),
                ("/static/over-limit", ("Range: bytes=0-3",), 413, b"static file too large"),
            ]
            for path, extra, expected, expected_body in cases:
                status, fields, data = get(path=path, headers=(origin, *extra))
                assert (status, data) == (expected, expected_body), (version, path, status)
                check_headers(fields, allowed, True)
                if path == "/static/file":
                    assert fields["ETag"] == etag
                if expected == 413:
                    assert "ETag" not in fields and "Content-Range" not in fields
                if expected == 206:
                    assert fields["Content-Range"] == f"bytes 2-5/{len(PAYLOAD)}"
            status, fields, _ = get(method="OPTIONS", headers=(origin, "Access-Control-Request-Method: GET"))
            assert status == 204
            check_headers(fields, allowed, True)
            status, fields, _ = get(headers=("Origin: https://other.example",))
            assert status == 403
            check_headers(fields, None, True)
            status, fields, _ = get(method="POST", headers=(origin, "Sec-Fetch-Site: cross-site"))
            assert status == 403
            check_headers(fields, allowed, True)
            status, _, metrics = get(path="/metrics", headers=("Authorization: Bearer fixture",))
            assert status == 200
            passes = 1 if version == "1.1" else 2
            for label, count in (("static", 12), ("rejected", 3)):
                series = f'sluice_route_request_duration_seconds_count{{route="{label}",host="",upstream=""}}'
                assert f"{series} {passes * count}\n".encode() in metrics

    assets = directory / "assets"
    assets.mkdir()
    (assets / "large").write_bytes(limit_data)
    routes = directory / "routes.json"
    routes.write_text(json.dumps({"routes": [
        {"host": "app.test", "path_prefix": "/docs", "static_dir": "assets"},
    ]}))
    with service(binary, directory, allowed, routes=routes) as port:
        for version in versions:
            def asset(method, *extra):
                return wire(port, version, directory, path="/docs/large?v=1", method=method,
                            headers=("Host: app.test", origin, "Range: bytes=2-5", *extra))

            # More consecutive HEAD requests than static slots exposes a retained body.
            for _ in range(17):
                status, fields, _ = asset("HEAD")
                assert status == 200 and fields.get_all("Content-Length") == [str(len(limit_data))], fields
                assert "Content-Range" not in fields
                check_headers(fields, allowed, True)
            status, fields, body = asset("GET", "If-Range: " + fields["ETag"])
            assert status == 200 and body == limit_data and "Content-Range" not in fields
            status, fields, body = asset("GET")
            assert status == 206 and body == limit_data[2:6]
            assert fields["Content-Range"] == f"bytes 2-5/{len(limit_data)}"

    small = b"static" * 1024
    (directory / "small").write_bytes(small)
    if http1_only:
        long_origin = "a" * 2048 + "://app.example"
        with service(binary, directory, long_origin) as port:
            status, fields, data = wire(port, "1.1", directory, "/static/small",
                                        headers=("Origin: " + long_origin,))
            assert (status, data) == (200, small)
            assert fields.get("Transfer-Encoding", "").lower() == "chunked"
            check_headers(fields, long_origin, True)

    limit = origin_limit(binary)
    assert limit == (7680 if http1_only else 384), limit
    longest = "https://" + "a" * (limit - len("https://"))
    with service(binary, directory, longest) as port:
        origin_header = "Origin: " + longest
        for version in versions:
            status, fields, data = wire(port, version, directory, "/static/small", headers=(origin_header,))
            assert (status, data) == (200, small)
            if http1_only:
                assert fields.get("Transfer-Encoding", "").lower() == "chunked"
            check_headers(fields, longest, True)
            status, fields, _ = wire(port, version, directory, "/static/small", "OPTIONS",
                                     (origin_header, "Access-Control-Request-Method: GET"))
            assert status == 204
            check_headers(fields, longest, True)
            assert fields["Access-Control-Allow-Methods"] == "GET, POST, OPTIONS", fields
            status, fields, data = wire(port, version, directory, "/static/small", "OPTIONS",
                                        browser_preflight(longest))
            assert (status, data) == (204, b""), (status, fields)
            check_headers(fields, longest, True)
            assert {name.lower() for name in fields if name.lower().startswith("access-control-")} == CORS_FIELDS
            assert fields.get_all("Access-Control-Allow-Methods") == ["GET, POST, OPTIONS"], fields
            assert fields.get_all("Access-Control-Allow-Headers") == ["Authorization"], fields
            status, fields, data = wire(port, version, directory, "/api/jobs/42", headers=(origin_header,))
            assert (status, data) == (200, b"42")
            assert fields.get_all("Access-Control-Allow-Origin") == [longest], fields
    check_startup(binary, limit)

    for root, policy, expected, expected_origin in [(None, allowed, 404, allowed),
                                                    (directory, None, 200, None),
                                                    (directory, "*", 200, "*")]:
        with service(binary, root, policy) as port:
            for version in versions:
                status, fields, _ = wire(port, version, directory, headers=(origin,))
                assert status == expected
                check_headers(fields, expected_origin, policy is not None)
                _, fields, _ = wire(port, version, directory)
                check_headers(fields, None, policy is not None)


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


@contextmanager
def listener(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def browser_cache(binary, chrome, directory):
    completed = Event()
    result = []
    requests = []

    class Page(QuietHandler):
        def do_GET(self):
            if self.path != "/":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(page.encode())

        def do_POST(self):
            if self.path != "/result":
                self.send_error(404)
                return
            result.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()
            completed.set()

    class Relay(QuietHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.path not in ("/static/first", "/static/second"):
                self.send_error(404)
                return
            headers = {k: self.headers[k] for k in ("Origin", "If-None-Match") if k in self.headers}
            conn = HTTPSConnection("127.0.0.1", backend, context=tls, timeout=5)
            try:
                conn.request("GET", self.path, headers=headers)
                response = conn.getresponse()
                body = response.read()
                requests.append((self.path, headers.get("Origin"), response.status, headers.get("If-None-Match")))
                self.send_response(response.status)
                for name in ("ETag", "Vary", "Access-Control-Allow-Origin"):
                    if response.getheader(name) is not None:
                        self.send_header(name, response.getheader(name))
                # Make this asset explicitly fresh in the browser's real HTTP cache.
                self.send_header("Cache-Control", "public, max-age=300")
                length = response.getheader("Content-Length")
                if length is not None:
                    self.send_header("Content-Length", length)
                elif response.status != 304:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                conn.close()

    tls = ssl._create_unverified_context()  # loopback, ephemeral Sluice certificate
    for key in ("first", "second"):
        (directory / key).write_text(key)
    with listener(Page) as app, listener(Relay) as relay:
        origin = f"http://127.0.0.1:{app.server_port}"
        page = """<script>
        async function run() {
            const base = 'http://127.0.0.1:PORT/static/';
            async function read(key, mode, cache) {
                const res = await fetch(base + key, {mode, cache, credentials: 'omit'});
                if (mode === 'no-cors') {
                    if (res.type !== 'opaque') throw Error('expected opaque');
                } else if (res.status !== 200 || await res.text() !== key) throw Error('unreadable ' + key);
            }
            await read('first', 'no-cors', 'default');
            await read('first', 'cors', 'force-cache');
            await read('first', 'cors', 'force-cache');
            await read('first', 'cors', 'no-cache');
            await read('second', 'cors', 'default');
            await read('second', 'no-cors', 'force-cache');
        }
        run().then(() => 'ok', e => String(e)).then(value =>
            fetch('/result', {method: 'POST', body: JSON.stringify(value)}));
        </script>""".replace("PORT", str(relay.server_port))
        with service(binary, directory, origin) as backend:
            browser = subprocess.Popen([chrome, "--headless", "--disable-gpu", "--no-first-run",
                                        "--disable-background-networking", f"--user-data-dir={directory / 'profile'}",
                                        origin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                assert completed.wait(35) and result == ["ok"], (result, requests)
            finally:
                stop(browser)
        # A cache switching Origin variants can fetch in full or revalidate
        # the same bytes. The repeated fresh read must stay off the wire.
        assert [(path, incoming) for path, incoming, _, _ in requests] == [
            ("/static/first", None), ("/static/first", origin), ("/static/first", origin),
            ("/static/second", origin), ("/static/second", None)], requests
        assert requests[0][2] == requests[3][2] == 200, requests
        assert requests[2][2] == 304, requests
        assert all(status == 200 or (status == 304 and validator)
                   for _, _, status, validator in requests), requests


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--http1-only", action="store_true", help="test a TLS build without HTTP/2")
    parser.add_argument("--startup-only", action="store_true",
                        help="only check --cors-origin parsing and limits; needs no TLS or network")
    parser.add_argument("--browser", help="also test cache order and revalidation in headless Chrome")
    args = parser.parse_args()
    if args.startup_only:
        binary = str(args.binary.resolve())
        check_startup(binary, origin_limit(binary))
        print("CORS origin startup checks passed.")
        raise SystemExit
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "file").write_bytes(PAYLOAD)
        check_wire(str(args.binary.resolve()), directory, args.http1_only)
        if args.browser:
            browser_cache(str(args.binary.resolve()), args.browser, directory)
    print("Static CORS checks passed.")
