"""Verify opt-in OTLP/HTTP span push from sluice-server against a loopback collector fixture."""
import argparse
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
import time


TOKEN = "fixture-token"
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT = "00f067aa0ba902b7"
H3_TRACE = "5ce0e9a56015fec5aadfa328ae398115"
H3_PARENT = "ab43eef8c1c26b4d"
RECOVERED = "0af7651916cd43dd8448eb211c80319c"
OUTCOMES = ("exported", "collector_rejected", "unconfirmed", "dropped_queue_full", "dropped_export_failed")


class Collector:
    """Records OTLP POSTs and answers according to `mode`.

    ok: 200 with an empty JSON response. partial: a chunked partial success that
    rejects one span, written in pieces. warning: 202 with a message and no
    rejected spans. impossible: rejects one more span than was sent. stall: a
    complete head whose body never arrives before the exporter times out.
    """

    def __init__(self):
        self.mode = "ok"
        self.posts = []
        self.hosts = set()
        self.lock = Lock()
        self.server = None
        self.port = 0

    def start(self):
        collector = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                doc = json.loads(body)
                spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
                mode = collector.mode
                with collector.lock:
                    collector.posts.append((mode, self.path, self.headers["Content-Type"], doc))
                    collector.hosts.add(self.headers["Host"])
                self.close_connection = True
                if mode == "stall":
                    self.raw(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n")
                    time.sleep(3)
                elif mode == "partial":
                    reply = json.dumps({"partialSuccess": {"rejectedSpans": "1", "errorMessage": "one span rejected"}}).encode()
                    half = len(reply) // 2
                    self.raw(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
                    self.raw(b"%x\r\n%s" % (half, reply[:half // 2]))
                    self.raw(reply[half // 2:half] + b"\r\n")
                    self.raw(b"%x\r\n%s\r\n0\r\n\r\n" % (len(reply) - half, reply[half:]))
                elif mode == "impossible":
                    self.reply(200, {"partialSuccess": {"rejectedSpans": str(len(spans) + 1)}})
                elif mode == "warning":
                    self.reply(202, {"partialSuccess": {"errorMessage": "attribute limit reached"}})
                else:
                    self.reply(200, {})

            def raw(self, data):
                self.wfile.write(data)
                self.wfile.flush()
                time.sleep(0.01)

            def reply(self, status, doc):
                data = json.dumps(doc).encode()
                self.raw(b"HTTP/1.1 %d OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s"
                         % (status, len(data), data))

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

    def spans(self, mode=None):
        with self.lock:
            return [span for m, _, _, doc in self.posts if mode is None or m == mode
                    for span in doc["resourceSpans"][0]["scopeSpans"][0]["spans"]]

    def ledger(self):
        """Exporter outcomes implied by every POST the collector answered."""
        counts = dict.fromkeys(("exported", "collector_rejected", "unconfirmed", "posts"), 0)
        with self.lock:
            for mode, _, _, doc in self.posts:
                n = len(doc["resourceSpans"][0]["scopeSpans"][0]["spans"])
                if mode == "stall":
                    continue
                counts["posts"] += 1
                if mode == "partial":
                    counts["exported"] += n - 1
                    counts["collector_rejected"] += 1
                elif mode == "impossible":
                    counts["unconfirmed"] += n
                else:
                    counts["exported"] += n
        return counts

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
    return {key: int(values[f'sluice_otlp_export_spans_total{{outcome="{key}"}}']) for key in OUTCOMES}


def wait_metric(client, predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        values = client.metrics()
        if predicate(values):
            return values
        time.sleep(0.2)
    raise AssertionError("metric condition not reached")


def settled(client, collector, timeout=15):
    """Metrics taken with nothing in flight and no POST answered meanwhile."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        before = collector.ledger()
        values = client.metrics()
        if values["sluice_otlp_export_queue_spans"] == 0 and collector.ledger() == before:
            return values, before
        time.sleep(0.2)
    raise AssertionError("export queue did not settle")


def h3_get(port, path, traceparent):
    """One HTTP/3 GET with aioquic; returns the response status."""
    import asyncio
    from aioquic.asyncio import QuicConnectionProtocol, connect
    from aioquic.h3.connection import H3Connection, H3_ALPN
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class H3Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = H3Connection(self._quic)
            self.finished = asyncio.get_running_loop().create_future()
            self.status = None

        def quic_event_received(self, event):
            for received in self.http.handle_event(event):
                if isinstance(received, HeadersReceived):
                    self.status = int(dict(received.headers)[b":status"])
                if getattr(received, "stream_ended", False) and not self.finished.done():
                    self.finished.set_result(self.status)

    async def request():
        config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost", idle_timeout=6)
        config.verify_mode = ssl.CERT_NONE
        async with connect("127.0.0.1", port, configuration=config, create_protocol=H3Client) as quic:
            stream = quic._quic.get_next_available_stream_id()
            quic.http.send_headers(stream, [
                (b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                (b":path", path.encode()), (b"traceparent", traceparent.encode()),
            ], end_stream=True)
            quic.transmit()
            return await asyncio.wait_for(quic.finished, 8)

    return asyncio.run(request())


HELPER_ARG = "__otlp-resolve"


def processes():
    """(pid, ppid, state, argv) of every visible process, zombies included.

    Uses /proc on Linux and `ps` elsewhere; None when neither is available.
    A zombie keeps its parent and its Z state, but /proc shows no argv for it.
    """
    if os.path.isdir("/proc/self/task"):
        found = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                stat = Path(f"/proc/{entry}/stat").read_text()
                argv = Path(f"/proc/{entry}/cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            fields = stat[stat.rindex(")") + 2:].split()
            found.append((int(entry), int(fields[1]), fields[0], [a.decode(errors="replace") for a in argv if a]))
        return found
    ps = shutil.which("ps")
    if ps is None:
        return None
    out = subprocess.run([ps, "-A", "-o", "pid=,ppid=,stat=,command="], capture_output=True, text=True, check=True).stdout
    found = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) >= 3:
            found.append((int(parts[0]), int(parts[1]), parts[2][0], parts[3].split() if len(parts) > 3 else []))
    return found


def children(pid):
    """(pid, state, argv) of the live children of `pid`, including unreaped ones."""
    listed = processes()
    return None if listed is None else [(p, state, argv) for p, ppid, state, argv in listed if ppid == pid]


def is_helper(argv):
    return len(argv) > 1 and argv[1] == HELPER_ARG


class HelperWatch:
    """Records resolver helpers seen running as children of the server.

    Polls the server's direct children in a thread. Helpers live for tens of
    milliseconds, so this sees most of them but proves nothing by missing one.
    """

    def __init__(self, server_pid):
        self.server_pid = server_pid
        self.seen = set()
        self.stopped = Event()
        self.thread = Thread(target=self.poll, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def child_pids(self):
        tasks = f"/proc/{self.server_pid}/task"
        if os.path.isdir(tasks):
            pids = []
            for tid in os.listdir(tasks):
                try:
                    pids.extend(int(p) for p in Path(f"{tasks}/{tid}/children").read_text().split())
                except OSError:
                    pass
            return [(pid, Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace").split("\0"))
                    for pid in pids if os.path.exists(f"/proc/{pid}/cmdline")]
        listed = children(self.server_pid) or []
        return [(pid, argv) for pid, _, argv in listed]

    def poll(self):
        while not self.stopped.is_set():
            try:
                for pid, argv in self.child_pids():
                    if is_helper(argv):
                        self.seen.add(pid)
            except (OSError, ValueError):
                pass
            time.sleep(0.0005)

    def stop(self):
        self.stopped.set()
        self.thread.join()


def expect_no_children(proc, where):
    """The live server has no child at all: no running and no unreaped helper."""
    listed = children(proc.pid)
    if listed is None:
        return False
    deadline = time.monotonic() + 2
    while listed and time.monotonic() < deadline and all(state != "Z" and is_helper(argv) for _, state, argv in listed):
        # A lookup may be running right now; it must still end reaped.
        time.sleep(0.05)
        listed = children(proc.pid)
    assert proc.poll() is None, f"server exited before the {where} check"
    assert not listed, (where, listed)
    return True


def surviving_helpers(binary):
    """Helpers of `binary` that still run anywhere, e.g. orphaned by the server."""
    listed = processes() or []
    found = []
    for pid, _, state, argv in listed:
        if not is_helper(argv) or state == "Z":
            continue
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = argv[0]
        if exe == binary:
            found.append(pid)
    return found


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
    token_dir = TemporaryDirectory()
    token_file = Path(token_dir.name) / "admin.token"
    token_file.write_text(TOKEN + "\n")
    os.chmod(token_file, 0o600)
    # The collector is addressed by name, which a resolver helper process resolves.
    args = [binary, "--port", str(port), "--admin-token-file", str(token_file),
            "--otlp-endpoint", f"http://localhost:{collector.port}/v1/traces", "--otlp-timeout-ms", "500"]
    if http3:
        args.extend(["--h3-max", "1"])
    proc = subprocess.Popen(args)
    client = Client(port)
    watch = None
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
        watch = HelperWatch(proc.pid).start()

        # Delivery: one traced and one untraced request reach the collector as an OTLP POST.
        before = time.time_ns()
        assert client.get("/healthz", {"traceparent": f"00-{TRACE}-{PARENT}-01"})[0] == 200
        after = time.time_ns()
        assert client.get("/api/jobs/7")[0] == 200
        span = collector.wait_span(lambda s: s["traceId"] == TRACE)
        assert span["parentSpanId"] == PARENT and span["spanId"] != PARENT and len(span["spanId"]) == 16
        assert span["name"] == "GET /healthz", span
        start, end = int(span["startTimeUnixNano"]), int(span["endTimeUnixNano"])
        assert before <= start <= after and start <= end <= after + 1_000_000_000, (before, start, end, after)
        assert span["attributes"][0] == {"key": "http.response.status_code", "value": {"intValue": "200"}}
        job = collector.wait_span(lambda s: s["name"] == "GET /api/jobs/:id")
        assert job["traceId"] != TRACE and "parentSpanId" not in job
        _, path, content_type, doc = collector.posts[0]
        assert (path, content_type) == ("/v1/traces", "application/json")
        assert doc["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"] == "sluice-server"
        assert all(s["name"] for s in collector.spans())
        # The name was resolved by a helper that is already reaped, while the server runs.
        lifecycle = expect_no_children(proc, "first delivery")

        # Pull: the operator ring keeps its own copy while push is enabled.
        status, body = client.get("/admin/spans", {"Authorization": "Bearer " + TOKEN})
        assert status == 200
        pulled = json.loads(body)["resourceSpans"][0]["scopeSpans"][0]["spans"]
        assert any(s["traceId"] == TRACE and s.get("parentSpanId") == PARENT and s["name"] == "GET /healthz"
                   for s in pulled)

        if http3:
            # Identify the HTTP/3 span by its own trace and parent, not by span counts.
            assert h3_get(port, "/healthz", f"00-{H3_TRACE}-{H3_PARENT}-01") == 200
            h3 = collector.wait_span(lambda s: s["traceId"] == H3_TRACE)
            assert h3["parentSpanId"] == H3_PARENT and h3["spanId"] != H3_PARENT, h3
            assert h3["name"] == "GET /healthz", h3
            assert h3["attributes"][0]["value"]["intValue"] == "200", h3

        values, ledger = settled(client, collector)
        counts = export_counts(values)
        assert counts["exported"] == ledger["exported"] and counts["collector_rejected"] == 0, (counts, ledger)
        failed = values["sluice_otlp_export_failed_attempts_total"]

        # Partial success over a split chunked reply: one span per POST is rejected, never retried.
        collector.mode = "partial"
        for _ in range(3):
            assert client.get("/healthz")[0] == 200
        wait_metric(client, lambda v: export_counts(v)["collector_rejected"] >= 1)
        collector.mode = "warning"
        assert client.get("/healthz")[0] == 200
        wait_metric(client, lambda v: v["sluice_otlp_export_partial_success_warnings_total"] >= 1)
        collector.mode = "impossible"
        assert client.get("/healthz")[0] == 200
        wait_metric(client, lambda v: export_counts(v)["unconfirmed"] >= 1)
        collector.mode = "ok"
        values, ledger = settled(client, collector)
        counts = export_counts(values)
        for key in ("exported", "collector_rejected", "unconfirmed"):
            assert counts[key] == ledger[key], (key, counts, ledger)
        assert values["sluice_otlp_export_failed_attempts_total"] == failed
        assert counts["dropped_export_failed"] == 0, counts
        ids = [s["spanId"] for s in collector.spans()]
        assert len(ids) == len(set(ids)), "a span was sent twice"

        # Stalled response: the head arrives but the body does not, so the attempt times out
        # and is never counted as delivered; the batch is dropped after bounded retries.
        collector.mode = "stall"
        for _ in range(3):
            assert client.get("/healthz")[0] == 200
        values = wait_metric(client, lambda v: v["sluice_otlp_export_failed_attempts_total"] >= failed + 3
                             and export_counts(v)["dropped_export_failed"] >= 1)
        assert export_counts(values)["exported"] == collector.ledger()["exported"]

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
        values, ledger = settled(client, collector, timeout=30)
        assert export_counts(values)["exported"] == ledger["exported"], (export_counts(values), ledger)

        # Each failed connect dropped the cached addresses, so helpers kept running during
        # the outage. Every one seen running as the server's child is reaped by it.
        watch.stop()
        if lifecycle:
            expect_no_children(proc, "recovery")
            assert not [pid for pid, _, _ in children(proc.pid) if pid in watch.seen]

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
        # The connection used the resolved address; Host kept the configured name.
        assert collector.hosts == {f"localhost:{collector.port}"}, collector.hosts
        # No helper outlived the server. Unreaped helpers were checked while it ran,
        # since its exit hands any zombie to init, which reaps it.
        assert not surviving_helpers(binary), surviving_helpers(binary)
        helpers = (f"{len(watch.seen)} resolver helpers seen running and reaped by the live server"
                   if lifecycle else "resolver helpers (process lifecycle not checked: no /proc or ps)")
        print(f"Verified OTLP push by name through {helpers}, partial success accounting, pull, stalled and unavailable"
              f" collectors, recovery and a {elapsed:.2f} s shutdown" + (" including HTTP/3." if http3 else "."))
    finally:
        if watch is not None:
            watch.stop()
        client.close()
        stop(proc)
        collector.stop()
        token_dir.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--http3", action="store_true",
                        help="also export a span for an HTTP/3 request (full build, needs aioquic)")
    options = parser.parse_args()
    run(str(Path(options.binary).resolve()), options.http3)
