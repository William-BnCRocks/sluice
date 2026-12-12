"""Run against a built TLS-enabled sluice-server. Uses only Python's standard library."""
from contextlib import ExitStack, contextmanager
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import time


@contextmanager
def upstream(name):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/timed?"):
                time.sleep(0.15)
            payload = name.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def run(binary, check_http2=False, check_http3=False):
    with ExitStack() as stack:
        first = stack.enter_context(upstream("first"))
        second = stack.enter_context(upstream("second"))
        directory = Path(stack.enter_context(TemporaryDirectory()))
        wildcard = dict(host="*.example.test", upstream_host="127.0.0.1", upstream_port=first)
        exact = dict(host="app.example.test", path_prefix="/api", upstream_host="127.0.0.1", upstream_port=second)
        initial = json.dumps(dict(routes=[wildcard])).encode()
        candidate = json.dumps(dict(routes=[exact, wildcard])).encode()
        old, new = directory / "confirmed.json", directory / "candidate.json"
        old.write_bytes(initial)
        new.write_bytes(candidate)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        for bad_args in (
            ["--port", "0", "--admin-token", "do-not-echo-secret"],
            ["--port", "0", "--admin-token=do-not-echo-secret"],
            ["--workers", "--admin-token=do-not-echo-secret", "--port", "0"],
        ):
            inline_probe = subprocess.run(
                [binary, *bad_args],
                capture_output=True, text=True, timeout=10,
            )
            assert inline_probe.returncode != 0, inline_probe
            assert "InlineAdminTokenNotSupported" in inline_probe.stderr, inline_probe
            assert "do-not-echo-secret" not in inline_probe.stderr and "do-not-echo-secret" not in inline_probe.stdout
        empty_file_probe = subprocess.run(
            [binary, "--port", "0", "--admin-token-file="],
            capture_output=True, text=True, timeout=10,
        )
        assert empty_file_probe.returncode != 0, empty_file_probe
        assert "MissingAdminTokenFile" in empty_file_probe.stderr, empty_file_probe
        local_token_file = directory / "local-admin.token"
        local_token_file.write_text("local-test\n")
        os.chmod(local_token_file, 0o600)
        args = [binary, "--routes-file", str(old), "--admin-token-file", str(local_token_file), "--port", str(port),
                "--cors-origin", "https://allowed.example.test"]
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE  # isolated fixture uses a new ephemeral certificate
        auth = {"Authorization": "Bearer local-test"}

        def request(path, method="GET", body=None, headers=None):
            conn = HTTPSConnection("127.0.0.1", port, context=tls, timeout=4)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                result = conn.getresponse()
                return result.status, result.headers, result.read()
            finally:
                conn.close()

        def start():
            proc = subprocess.Popen(args, stderr=subprocess.DEVNULL)
            def stop(require_clean=False):
                proc.terminate()
                try:
                    code = proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    if require_clean:
                        raise
                else:
                    if require_clean:
                        assert code == 0, code
            stack.callback(stop)
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(f"server exited with {proc.returncode}")
                try:
                    if request("/readyz")[0] == 200:
                        return stop
                except OSError:
                    time.sleep(0.05)
            raise RuntimeError("server did not become ready")

        stop = start()
        # The trace must survive the pump recycling the inline request buffer.
        trace_id, parent_id = "1234567890abcdef1234567890abcdef", "1234567890abcdef"
        wall_start = time.time_ns()
        assert request("/timed?arbitrary-client-value", headers={
            "Host": "varying.example.test", "traceparent": f"00-{trace_id}-{parent_id}-01"})[2] == b"first"
        wall_end = time.time_ns()
        export = json.loads(request("/admin/spans", headers=auth)[2])
        spans = export["resourceSpans"][0]["scopeSpans"][0]["spans"]
        traced = next(s for s in spans if s["traceId"] == trace_id)
        assert traced["parentSpanId"] == parent_id and traced["spanId"] != parent_id
        epoch = int(traced["startTimeUnixNano"])
        assert wall_start <= epoch <= wall_end and int(traced["endTimeUnixNano"]) - epoch >= 130_000_000
        status, _, scrape = request("/metrics", headers=auth)
        assert status == 200
        label = f'route="/",host="*.example.test",upstream="127.0.0.1:{first}"'.encode()
        assert b"sluice_route_request_duration_seconds_count{" + label + b"} 1\n" in scrape
        total = next(row for row in scrape.splitlines() if row.startswith(b"sluice_route_request_duration_seconds_sum{" + label))
        assert float(total.split()[-1]) >= .13
        assert b"arbitrary-client-value" not in scrape and b"varying.example.test" not in scrape
        assert int(next(row for row in scrape.splitlines() if row.startswith(b"sluice_tcp_connections_active ")).split()[-1]) >= 1
        # Request counters survive an unconsumed 64-entry span ring and query churn.
        for i in range(70):
            assert request(f"/item?q={i}", headers={"Host": "another.example.test"})[2] == b"first"
        # Only requests that reach the upstream belong to this route.
        proxy_headers = {"Host": "another.example.test"}
        assert request("/item", headers={**proxy_headers, "Origin": "https://denied.example"})[0] == 403
        assert request("/item", headers={**proxy_headers, **auth})[0] == 403
        assert request("/item", "OPTIONS", headers={**proxy_headers, "Origin": "https://allowed.example.test",
                                                      "Access-Control-Request-Method": "GET"})[0] == 204
        assert request("/admin/drain", "POST", headers={**auth, "Early-Data": "1"})[0] == 425
        overflow_scrape = request("/metrics", headers=auth)[2]
        assert b"sluice_route_request_duration_seconds_count{" + label + b"} 71\n" in overflow_scrape
        assert b'sluice_route_request_duration_seconds_count{route="rejected",host="",upstream=""} 4\n' in overflow_scrape
        assert b"another.example.test" not in overflow_scrape and b"/item" not in overflow_scrape
        for protected in ("/metrics", "/metrics?format=text", "/admin/routes", "/admin/routes?readback"):
            assert request(protected)[0] == 401
            assert request(protected, headers=auth)[0] == 200
        browser_origin = "https://allowed.example.test"
        control_headers = {"authorization", "content-type", "if-match", "idempotency-key", "sluice-route-file-sha256"}
        status, headers, _ = request("/admin/routes/apply", "OPTIONS", headers={
            "Origin": browser_origin, "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": ", ".join(sorted(control_headers))})
        assert status == 204 and headers["Access-Control-Allow-Origin"] == browser_origin
        assert control_headers <= set(headers["Access-Control-Allow-Headers"].lower().split(", "))
        status, headers, live = request("/admin/routes", headers={**auth, "Origin": browser_origin})
        assert status == 200 and live == initial
        assert {"etag", "idempotency-key"} <= set(headers["Access-Control-Expose-Headers"].lower().split(", "))
        tag = headers["ETag"]
        assert tag
        old.write_bytes(live)
        output = subprocess.check_output([binary, "routes", "diff", str(old), str(new)])
        scope, *changes = map(json.loads, output.splitlines())
        assert scope == {"scope": "http_proxy_upstream_selection"}
        assert [(row["host"], row["path"]) for row in changes] == [
            ("app.example.test", "/"), ("app.example.test", "/api")]
        names = {first: b"first", second: b"second"}

        def check_traffic(side):
            for row in changes:
                status, _, body = request(row["path"], headers={"Host": row["host"]})
                destination = row[side]
                if destination is None:
                    assert status == 404
                else:
                    assert status == 200 and body == names[destination["port"]]

        check_traffic("before")
        validate = "/admin/routes/validate"
        apply = "/admin/routes/apply"
        def histogram_count():
            status, _, metrics = request("/metrics", headers=auth)
            assert status == 200
            return int(next(line.split()[1] for line in metrics.splitlines()
                            if line.startswith(b"sluice_http_request_duration_seconds_count ")))

        before_count = histogram_count()
        assert request(validate, "POST", candidate, auth)[0] == 200
        assert histogram_count() == before_count + 2  # the preceding scrape and validation
        for prefix in ("/admin/", "/admin/releases", "/.well-known/acme-challenge/token"):
            reserved = json.dumps({"routes": [wildcard, dict(exact, path_prefix=prefix)]}).encode()
            status, _, detail = request(validate, "POST", reserved, auth)
            assert status == 400 and json.loads(detail) == {"route_index": 1, "error": "reserved_builtin_path_prefix"}
        for prefix in ("/admin", "/.well-known/acme-challenge", "/healthz", "/readyz", "/metrics"):
            reachable = json.dumps({"routes": [dict(exact, path_prefix=prefix)]}).encode()
            assert request(validate, "POST", reachable, auth)[0] == 200
        bad = json.dumps({"routes": [exact, exact]}).encode()
        publication = dict(auth, **{"If-Match": tag, "Idempotency-Key": "publish-1"})
        assert request(apply, "POST", candidate, auth)[0] == 428
        route_series = b'sluice_route_request_duration_seconds_count{route="/admin/routes",host="",upstream=""}'
        def control_count():
            return int(next(line.split()[-1] for line in request("/metrics", headers=auth)[2].splitlines()
                            if line.startswith(route_series)))
        admitted = control_count()
        assert request(apply, "POST", candidate, {**publication, "Sec-Fetch-Site": "cross-site"})[0] == 403
        assert request(apply, "POST", candidate, {**publication, "Early-Data": "1"})[0] == 425
        assert request(apply, "POST", candidate, {**publication, "Origin": "https://other.example.test"})[0] == 403
        assert control_count() == admitted
        assert request("/admin/routes", headers=auth)[1]["ETag"] == tag
        status, _, detail = request(apply, "POST", bad, publication)
        assert status == 400 and json.loads(detail)["route_index"] == 1
        assert request("/admin/routes", headers=auth)[1]["ETag"] == tag
        check_traffic("before")
        # Discard the first receipt. Reconcile from a new connection.
        assert request(apply, "POST", candidate, publication)[0] == 200
        status, headers, live = request("/admin/routes", headers=auth)
        new_tag = headers["ETag"]
        assert status == 200 and live == candidate and new_tag != tag
        assert headers["Idempotency-Key"] == "publish-1"
        check_traffic("after")
        status, headers, _ = request(apply, "POST", candidate, publication)
        assert status == 200 and headers["ETag"] == new_tag
        assert request(apply, "POST", initial, publication)[0] == 409
        stale = dict(publication, **{"Idempotency-Key": "publish-2"})
        assert request(apply, "POST", initial, stale)[0] == 412
        assert request("/admin/routes", headers=auth)[2] == candidate
        # A full table exceeds the pump's inline request slab. Its digest pins
        # the local file read during validation/publication to the previewed bytes.
        long_host = ".".join(["a" * 55, "b" * 55, "c" * 45, "example", "test"])
        many = [dict(exact, host=f"app{i}.example.test") for i in range(256)]
        many[0]["host"] = long_host
        large = json.dumps({"routes": many}).encode()
        assert len(large) > 16384
        old.write_bytes(large)
        staged = dict(auth, **{"Sluice-Route-File-SHA256": hashlib.sha256(large).hexdigest(),
                               "If-Match": new_tag, "Idempotency-Key": "publish-full-table"})
        wrong = dict(staged, **{"Sluice-Route-File-SHA256": "0" * 64})
        for malformed in ("A" * 64, "g" * 64, "a" * 63):
            invalid = dict(staged, **{"Sluice-Route-File-SHA256": malformed})
            status, _, detail = request(apply, "POST", b"", invalid)
            assert status == 400 and json.loads(detail)["error"] == "invalid_staged_digest"
        assert request(apply, "POST", b"", wrong)[0] == 409
        assert request(validate, "POST", b"", staged)[0] == 200
        assert request("/admin/routes", headers=auth)[2] == candidate
        assert request(apply, "POST", b"", staged)[0] == 200
        assert request("/admin/routes", headers=auth)[2] == large
        assert request("/api", headers={"Host": "app255.example.test"})[2] == b"second"
        status, _, full_scrape = request("/metrics", headers=auth)
        used_route = f'sluice_route_request_duration_seconds_count{{route="/api",host="app255.example.test",upstream="127.0.0.1:{second}"}} 1'.encode()
        assert status == 200 and used_route in full_scrape.splitlines() and len(full_scrape) > 65_536
        assert long_host.encode() in full_scrape
        if check_http2:
            h2_scrape = subprocess.check_output(["curl", "--http2", "-ksS", "--max-time", "8",
                "-H", "Authorization: Bearer local-test", "-w", "\\n%{http_version} %{http_code}",
                f"https://127.0.0.1:{port}/metrics"])
            assert h2_scrape.endswith(b"\n2 200") and used_route in h2_scrape.splitlines()
            def http2_host(host):
                result = subprocess.check_output([
                    "curl", "--http2", "--insecure", "--silent", "--show-error", "--max-time", "5",
                    "--header", "Host: " + host, "--write-out", "\\n%{http_version} %{http_code}",
                    f"https://127.0.0.1:{port}/api"])
                body, status = result.rsplit(b"\n", 1)
                return body, status
            assert http2_host(f"{long_host}:{port}") == (b"second", b"2 200")
            assert http2_host("a" * 261)[1] == b"2 400"
        old.write_bytes(initial)
        assert request(apply, "POST", b"", staged)[0] == 200
        assert request("/admin/routes", headers=auth)[2] == large
        stop()
        stop = start()
        status, headers, live = request("/admin/routes", headers=auth)
        assert status == 200 and live == initial and headers["ETag"] not in (tag, new_tag)
        assert request(apply, "POST", candidate, publication)[0] == 412
        stop()
        args.extend(["--rate-limit", "1"])
        stop = start()
        time.sleep(1.1)
        status, headers, _ = request("/admin/routes", headers=auth)
        assert status == 200
        limited_tag = headers["ETag"]
        limited = dict(publication, **{"If-Match": limited_tag})
        status, headers, _ = request(apply, "POST", candidate, {**limited, "Origin": browser_origin})
        assert status == 429 and headers["Access-Control-Allow-Origin"] == browser_origin
        time.sleep(1.1)
        status, headers, live = request("/admin/routes", headers=auth)
        assert status == 200 and headers["ETag"] == limited_tag and live == initial
        stop()
        args[:] = [binary, "--port", str(port), f"--admin-token-file={local_token_file}"]
        stop = start()
        assert request("/metrics?view=app")[0] == 401
        assert request("/metrics?view=app", headers=auth)[0] == 200
        stop()
        args[:] = [binary, "--upstream", f"127.0.0.1:{first}", "--port", str(port),
                   "--admin-token-file", str(local_token_file)]
        stop = start()
        assert request("/metrics")[0] == 401
        assert request("/metrics?view=app")[0] == 401
        assert request("/metrics?view=app", headers=auth)[0] == 200
        assert request("/proxied")[2] == b"first"
        assert request("/proxied", headers={"Authorization": "Bearer downstream-demo"})[2] == b"first"
        assert request("/proxied", headers=auth)[0] == 403
        stop()

        def h2_status(target, headers=()):
            cmd = ["curl", "--http2", "-ksS", "--max-time", "5", "-o", os.devnull, "-w", "%{http_version} %{http_code}"]
            for header in headers:
                cmd.extend(["-H", header])
            return subprocess.check_output([*cmd, f"https://127.0.0.1:{port}{target}"])

        # The packaged service supplies no operator token.
        args[:] = [binary, "--port", str(port)]
        if check_http3:
            args.extend(["--h3-max", "2"])
        stop = start()
        assert request("/healthz")[0] == 200
        assert request("/admin/health", headers=auth)[0] == 403
        assert request("/metrics?view=operator")[0] == 403
        if check_http2:
            assert h2_status("/admin/health") == b"2 403"
        if check_http3:
            for target, expected in (("/healthz", b"200"), ("/admin/health", b"403")):
                probe = subprocess.check_output([binary, "--h3-probe", str(port), target],
                                                stderr=subprocess.STDOUT, timeout=8)
                assert probe.splitlines()[0] == b"HTTP/3 " + expected, probe
        stop()
        token_file = directory / "operator-token"
        token = "x" * 488
        token_file.write_text(token + "\n", encoding="ascii")
        allowed_origin = "https://allowed.example.test"
        args[:] = [binary, "--port", str(port), "--admin-token-file", str(token_file), "--cors-origin", allowed_origin]
        if check_http3:
            args.extend(["--h3-max", "2", "--stun-port", "0", "--stun-max", "1"])
        stop = start()
        assert request("/metrics?view=operator")[0] == 401
        status, headers, _ = request("/metrics", "OPTIONS", headers={
            "Origin": allowed_origin, "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization"})
        assert status == 204 and headers["Access-Control-Allow-Origin"] == allowed_origin
        assert "authorization" in headers["Access-Control-Allow-Headers"].lower().split(", ")
        status, headers, _ = request("/metrics", headers={"Origin": allowed_origin})
        assert status == 401 and headers["Access-Control-Allow-Origin"] == allowed_origin
        assert headers["WWW-Authenticate"] == "Bearer"
        assert request("/admin/health", headers={"Authorization": "Bearer " + token})[0] == 200
        if check_http2:
            assert h2_status("/metrics?view=operator", ["Accept: application/json", "User-Agent: sluice-test",
                                                        "Authorization: Bearer " + token]) == b"2 200"
        stop(require_clean=check_http3)
        print("Managed route preview, live forwarding, conditional apply, retry, and restart passed.")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve()), check_http2="--http2" in sys.argv[2:], check_http3="--http3" in sys.argv[2:])
