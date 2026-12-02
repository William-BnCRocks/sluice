"""Verify opt-in OTLP/HTTP span push from sluice-server against a loopback collector fixture."""
import argparse
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import signal
import socket
import ssl
import subprocess
from threading import Lock, Thread
import time


TOKEN = "fixture-token"
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT = "00f067aa0ba902b7"
RECOVERED = "0af7651916cd43dd8448eb211c80319c"


class Collector:
    """Records OTLP POSTs. In "stall" mode it holds each request past the exporter timeout."""

    def __init__(self):
        self.mode = "ok"
        self.posts = []
        self.lock = Lock()
        self.server = None
        self.port = 0

    def start(self):
        collector = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                if collector.mode == "stall":
                    time.sleep(3)
                    return
                body = self.rfile.read(int(self.headers["Content-Length"]))
                with collector.lock:
                    collector.posts.append((self.path, self.headers["Content-Type"], json.loads(body)))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        server.daemon_threads = True
        server.block_on_close = False
        self.server = server
        self.port = server.server_address[1]
        Thread(target=server.serve_forever, daemon=True).start()

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def spans(self):
        with self.lock:
            return [span for _, _, doc in self.posts for span in doc["resourceSpans"][0]["scopeSpans"][0]["spans"]]

    def wait_span(self, predicate, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = [span for span in self.spans() if predicate(span)]
            if found:
                return found[0]
            time.sleep(0.05)
        raise AssertionError("collector did not receive the expected span")


class Client:
    def __init__(self, port):
        self.port = port
        self.context = ssl.create_default_context()
        self.context.check_hostname = False
        self.context.verify_mode = ssl.CERT_NONE
        self.conn = None

    def get(self, path, headers=None):
        for _ in range(2):
            if self.conn is None:
                self.conn = HTTPSConnection("127.0.0.1", self.port, context=self.context, timeout=8)
            try:
                self.conn.request("GET", path, headers=headers or {})
                response = self.conn.getresponse()
                body = response.read()
                if response.getheader("Connection", "").lower() == "close":
                    self.close()
                return response.status, body
            except (ConnectionError, OSError):
                self.close()
        raise RuntimeError(f"GET {path} failed twice")

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def metrics(self):
        status, body = self.get("/metrics", {"Authorization": "Bearer " + TOKEN})
        assert status == 200, status
        values = {}
        for line in body.decode().splitlines():
            if line and not line.startswith("#"):
                name, value = line.rsplit(" ", 1)
                values[name] = float(value)
        return values


def export_counts(values):
    return {key: int(values[f'sluice_otlp_export_spans_total{{outcome="{key}"}}'])
            for key in ("exported", "dropped_queue_full", "dropped_export_failed")}


def wait_metric(client, predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        values = client.metrics()
        if predicate(values):
            return values
        time.sleep(0.2)
    raise AssertionError("metric condition not reached")


def stop(proc):
    if proc.poll() is None:
        proc.kill()
        proc.wait()


def run(binary, http3):
    collector = Collector()
    collector.start()
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    args = [binary, "--port", str(port), "--admin-token", TOKEN,
            "--otlp-endpoint", f"http://127.0.0.1:{collector.port}/v1/traces", "--otlp-timeout-ms", "500"]
    if http3:
        args.extend(["--h3-max", "1"])
    proc = subprocess.Popen(args)
    client = Client(port)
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

        # Delivery: one traced and one untraced request reach the collector as an OTLP POST.
        before = time.time_ns()
        assert client.get("/healthz", {"traceparent": f"00-{TRACE}-{PARENT}-01"})[0] == 200
        after = time.time_ns()
        assert client.get("/api/jobs/7")[0] == 200
        span = collector.wait_span(lambda s: s["traceId"] == TRACE)
        assert span["parentSpanId"] == PARENT and span["spanId"] != PARENT and len(span["spanId"]) == 16
        start, end = int(span["startTimeUnixNano"]), int(span["endTimeUnixNano"])
        assert before <= start <= after and start <= end <= after + 1_000_000_000, (before, start, end, after)
        assert span["attributes"][0] == {"key": "http.response.status_code", "value": {"intValue": "200"}}
        collector.wait_span(lambda s: s["traceId"] != TRACE and "parentSpanId" not in s)
        path, content_type, doc = collector.posts[0]
        assert (path, content_type) == ("/v1/traces", "application/json")
        assert doc["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"] == "sluice-server"

        # Pull: the operator ring keeps its own copy while push is enabled.
        status, body = client.get("/admin/spans", {"Authorization": "Bearer " + TOKEN})
        assert status == 200
        pulled = json.loads(body)["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert any(s["traceId"] == TRACE and s.get("parentSpanId") == PARENT for s in pulled)

        if http3:
            exported = len(collector.spans())
            probe = subprocess.run([binary, "--h3-probe", str(port), "/healthz"], capture_output=True, timeout=20)
            assert b"HTTP/3 200" in probe.stderr, probe.stderr
            deadline = time.monotonic() + 10
            while len(collector.spans()) <= exported and time.monotonic() < deadline:
                time.sleep(0.05)
            assert len(collector.spans()) > exported, "HTTP/3 span was not exported"

        # Stalled collector: attempts time out and the batch is dropped after bounded retries.
        collector.mode = "stall"
        for _ in range(3):
            assert client.get("/healthz")[0] == 200
        values = wait_metric(client, lambda v: v["sluice_otlp_export_failed_attempts_total"] >= 3
                             and export_counts(v)["dropped_export_failed"] >= 1)

        # Unavailable collector: the queue overflows while requests keep succeeding.
        # The worker drops failed batches meanwhile, so keep sending until the queue overflows.
        collector.stop()
        for _ in range(20):
            for _ in range(200):
                assert client.get("/healthz")[0] == 200
            values = client.metrics()
            counts = export_counts(values)
            if counts["dropped_queue_full"]:
                break
        assert counts["dropped_queue_full"] >= 1, counts
        queued = int(values["sluice_otlp_export_queue_spans"])
        assert 0 < queued <= 1024 + 64, queued  # queue plus one in-flight batch
        completed = int(values["sluice_http_request_duration_seconds_count"])
        assert completed == sum(counts.values()) + queued, (completed, counts, queued)

        # Recovery: a restarted collector on the same port receives new spans.
        # The backlog drains first; a span offered while the queue is still full is dropped.
        collector.mode = "ok"
        collector.start()
        wait_metric(client, lambda v: v["sluice_otlp_export_queue_spans"] < 512
                    and export_counts(v)["exported"] > counts["exported"], timeout=30)
        assert client.get("/healthz", {"traceparent": f"00-{RECOVERED}-{PARENT}-01"})[0] == 200
        collector.wait_span(lambda s: s["traceId"] == RECOVERED, timeout=30)

        # Shutdown with a stalled delivery in flight finishes within the exporter budget.
        collector.mode = "stall"
        for _ in range(3):
            assert client.get("/healthz")[0] == 200
        time.sleep(1.3)
        client.close()
        started = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        code = proc.wait(timeout=10)
        elapsed = time.monotonic() - started
        assert code == 0 and elapsed < 4, (code, elapsed)
        print(f"Verified OTLP push, pull, outage accounting, recovery and a {elapsed:.2f} s shutdown"
              + (" including HTTP/3." if http3 else "."))
    finally:
        client.close()
        stop(proc)
        collector.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--http3", action="store_true", help="also export a span for an HTTP/3 request (full build)")
    options = parser.parse_args()
    run(str(Path(options.binary).resolve()), options.http3)
