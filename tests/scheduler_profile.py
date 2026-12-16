"""Linux loopback scheduler comparison. Example: python3 tests/scheduler_profile.py old new --rounds 2

Use identical TLS-enabled build profiles. Each case starts a fresh server.
Warm samples exclude one priming request per client. Cold samples include TLS.
CPU is server process time from /proc, RSS and high water mark are KiB.
Numbers include loopback client/origin scheduling and are not CI thresholds.
"""
import argparse
import asyncio
from contextlib import contextmanager
from functools import partial
import json
from math import ceil
import multiprocessing
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
import time


LOOPBACK = "127.0.0.1"
SLOW_MS = 20


def body(lane, path):
    return (lane.encode() + path).ljust(1024, b".")


async def origin(reader, writer, lane):
    try:
        while True:
            request = await reader.readuntil(b"\r\n\r\n")
            path = request.split(b" ", 2)[1]
            if lane == "slow":
                await asyncio.sleep(SLOW_MS / 1000)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n" + body(lane, path))
            await writer.drain()
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        writer.close()


def serve(pipe):
    async def start():
        servers = {}
        for lane in ("fast", "slow"):
            servers[lane] = await asyncio.start_server(partial(origin, lane=lane), LOOPBACK, 0)
        pipe.send([dict(host=lane + ".test", upstream_host=LOOPBACK,
                        upstream_port=server.sockets[0].getsockname()[1])
                   for lane, server in servers.items()])
        await asyncio.gather(*(server.serve_forever() for server in servers.values()))

    asyncio.run(start())


@contextmanager
def upstreams():
    rx, tx = multiprocessing.Pipe(duplex=False)
    process = multiprocessing.Process(target=serve, args=(tx,))
    process.start()
    try:
        tx.close()
        if not rx.poll(5):
            raise TimeoutError("origins did not start")
        yield rx.recv()
    finally:
        rx.close()
        process.terminate()
        process.join()


def cpu_seconds(pid):
    # The comm field can contain spaces and parentheses.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def memory(pid):
    return {row.split(":")[0]: int(row.split()[1])
            for row in Path(f"/proc/{pid}/status").read_text().splitlines()
            if row.startswith(("VmRSS:", "VmHWM:"))}


def latency(samples):
    ordered = sorted(samples)
    return {f"p{p}_ms": round(ordered[ceil(len(ordered) * p / 100) - 1] * 1000, 3)
            for p in (50, 99)}


async def request(pair, lane, client, iteration, cold):
    reader, writer = pair
    path = f"/{client}/{iteration}".encode()
    option = b"close" if cold else b"keep-alive"
    writer.write(b"GET " + path + b" HTTP/1.1\r\nHost: " + lane.encode() +
                 b".test\r\nConnection: " + option + b"\r\n\r\n")
    await writer.drain()
    headers = (await reader.readuntil(b"\r\n\r\n")).lower().split(b"\r\n")
    if (headers[0].split()[1] != b"200" or b"content-length: 1024" not in headers
            or b"connection: " + option not in headers):
        raise ValueError((lane, path, headers))
    if await reader.readexactly(1024) != body(lane, path):
        raise ValueError(("incorrect response", lane, path))


async def measure(server, port, mode, width, iterations):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE  # ephemeral loopback certificate

    async def connect(lane):
        return await asyncio.open_connection(LOOPBACK, port, ssl=tls, server_hostname=lane + ".test")

    for _ in range(250):
        if server.poll() is not None:
            raise RuntimeError(f"server exited with status {server.returncode}")
        try:
            _, probe = await connect("fast")
        except ConnectionRefusedError:
            await asyncio.sleep(.02)
            continue
        probe.close()
        await probe.wait_closed()
        break
    else:
        raise TimeoutError("server did not start")

    await asyncio.sleep(.1)
    idle = memory(server.pid)["VmRSS"]
    cold = mode == "cold"
    clients = ["slow" if mode == "slow" or (mode == "mixed" and i % 2) else "fast"
               for i in range(width)]
    samples = {lane: [] for lane in sorted(set(clients))}
    pairs = [None] * width

    async def prime(i, lane):
        pairs[i] = await connect(lane)
        await request(pairs[i], lane, i, -1, False)

    async def worker(i, lane):
        for j in range(iterations):
            start = time.perf_counter()
            if cold:
                pairs[i] = await connect(lane)
            await request(pairs[i], lane, i, j, cold)
            samples[lane].append(time.perf_counter() - start)
            if cold:
                pairs[i][1].close()
                pairs[i] = None

    try:
        if not cold:
            await asyncio.gather(*(prime(i, lane) for i, lane in enumerate(clients)))
        cpu = cpu_seconds(server.pid)
        start = time.perf_counter()
        await asyncio.gather(*(worker(i, lane) for i, lane in enumerate(clients)))
        elapsed = time.perf_counter() - start
        used = cpu_seconds(server.pid) - cpu
        rss = memory(server.pid)
        count = width * iterations
        return dict(mode=mode, clients=width, requests=count, slow_ms=SLOW_MS,
                    rps=round(count / elapsed, 1), cpu_us_per_request=round(1e6 * used / count, 1),
                    cpu_tick_us_per_request=1e6 / (os.sysconf("SC_CLK_TCK") * count),
                    idle_kib=idle, end_kib=rss["VmRSS"], peak_kib=rss["VmHWM"],
                    lanes={lane: dict(requests=len(times), **latency(times))
                           for lane, times in samples.items()})
    finally:
        for pair in pairs:
            if pair:
                pair[1].close()


def bound_port(server, log):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        # pread leaves the child's file position untouched and cannot wait for a newline.
        startup = os.pread(log.fileno(), 65536, 0)
        if server.poll() is not None:
            raise RuntimeError(f"server exited during startup with status {server.returncode}")
        match = re.search(rb"listening on https://127\.0\.0\.1:(\d+)\s", startup)
        if match:
            return int(match[1])
        time.sleep(.01)
    raise TimeoutError("no bound port in server startup log")


def stop(server):
    server.terminate()
    try:
        status = server.wait(timeout=10)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()
        raise
    if status:
        raise subprocess.CalledProcessError(status, server.args)


def add_server_diagnostics(error, log):
    limit = 4096
    try:
        start = max(0, os.fstat(log.fileno()).st_size - limit)
        tail = os.pread(log.fileno(), limit, start)
    except OSError as exc:
        error.add_note(f"could not read server stderr: {exc}")
        return
    if tail:
        error.add_note("server stderr (last 4096 bytes):\n" + tail.decode(errors="replace"))


def benchmark(binary, routes, case):
    with TemporaryDirectory() as directory, TemporaryFile() as log:
        table = Path(directory) / "routes.json"
        table.write_text(json.dumps(dict(routes=routes)))
        token = Path(directory) / "admin.token"
        token.touch(mode=0o600)
        token.write_text(secrets.token_hex(32) + "\n")
        server = subprocess.Popen([str(binary.resolve()), "--port", "0",
                                   "--routes-file", str(table), "--admin-token-file", str(token)],
                                  stderr=log)
        try:
            port = bound_port(server, log)
            result = asyncio.run(asyncio.wait_for(measure(server, port, *case), timeout=90))
        except BaseException as error:
            try:
                stop(server)
            except Exception as shutdown:
                error.add_note(f"server shutdown also failed: {shutdown}")
            add_server_diagnostics(error, log)
            raise
        try:
            stop(server)
        except BaseException as error:
            add_server_diagnostics(error, log)
            raise
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument("--rounds", type=int, default=2, help="reverse binary order on alternate rounds")
    parser.add_argument("--scale", type=int, choices=(64, 128, 256, 512),
                        help="run a warm connection sweep up to the configured pump capacity")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    cases = [("warm", 1, 200), ("warm", 32, 32), ("cold", 32, 8),
             ("slow", 1, 100), ("mixed", 32, 32)]
    if args.scale:
        cases = [("warm", n, 4096 // n) for n in (64, 128, 256, 512) if n <= args.scale]
    with upstreams() as routes:
        for index in range(args.rounds):
            for binary in args.binaries[::1 if index % 2 == 0 else -1]:
                for case in cases:
                    result = benchmark(binary, routes, case)
                    print(json.dumps(dict(binary=str(binary), round=index + 1, **result)), flush=True)
