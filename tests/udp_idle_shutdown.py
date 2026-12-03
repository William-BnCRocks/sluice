"""Post-exchange smoke check: after one HTTP/3 and one STUN exchange, shutdown ends sluice-server within the drain window.

Each run serves one datagram exchange on the HTTP/3 and STUN workers and then shuts the server down with
/admin/drain or SIGTERM. It does not prove that both workers were parked in a receive when shutdown began.
Every run is repeated with SIGIO blocked in the server's inherited signal mask, because threaded std.Io
interrupts a canceled worker's blocking receive with SIGIO. Linux only.
"""
import argparse
from http.client import HTTPSConnection
import os
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time


DRAIN_WINDOW = 0.5
# Process exit and the wait below each add a little scheduler latency.
SLACK = 0.25
STARTUP = 10
BUDGET = 3
SIGIO_BIT = 1 << (signal.SIGIO - 1)


def stop(proc):
    if proc.poll() is None:
        proc.kill()
        proc.wait()


def block_sigio():
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGIO})


def blocked_signals(status):
    match = re.search(r"^SigBlk:\s*([0-9a-f]+)$", status, re.MULTILINE)
    assert match, status
    return int(match.group(1), 16)


def check_inherited_mask():
    """Confirm the variant's preexec_fn really hands a blocked SIGIO to the exec'd program."""
    status = subprocess.run(["cat", "/proc/self/status"], preexec_fn=block_sigio, capture_output=True, text=True,
                            timeout=STARTUP, check=True).stdout
    assert blocked_signals(status) & SIGIO_BIT, status


def read_first_line(proc, deadline):
    """Read the startup line from stderr without waiting past the deadline."""
    fd = proc.stderr.fileno()
    data = b""
    while b"\n" not in data:
        remaining = deadline - time.monotonic()
        assert remaining > 0, f"no startup line within {STARTUP} s: {data!r}"
        ready, _, _ = select.select([fd], [], [], remaining)
        if ready:
            chunk = os.read(fd, 4096)
            assert chunk, f"server exited before listening ({proc.poll()}): {data!r}"
            data += chunk
    return data.split(b"\n", 1)[0].decode(errors="replace")


def discard(pipe):
    """Keep the server from blocking on a full stderr pipe, and close it once the server is gone."""
    with pipe:
        while os.read(pipe.fileno(), 4096):
            pass


def start(binary, sigio_blocked):
    proc = subprocess.Popen([binary, "--port", "0", "--admin-token", "fixture-token", "--h3-max", str(BUDGET),
                             "--stun-max", str(BUDGET), "--stun-port", "0"], stderr=subprocess.PIPE,
                            preexec_fn=block_sigio if sigio_blocked else None)
    try:
        line = read_first_line(proc, time.monotonic() + STARTUP)
        threading.Thread(target=discard, args=(proc.stderr,), daemon=True).start()
        match = re.search(r"listening on https://127\.0\.0\.1:(\d+) .*h3_max=(\d+) stun_max=(\d+)@(\d+)", line)
        assert match, line
        assert match.group(2) == match.group(3) == str(BUDGET), line
        return proc, int(match.group(1)), int(match.group(4))
    except BaseException:
        stop(proc)
        raise


def exercise(binary, port, stun_port):
    """Serve one datagram exchange on each worker."""
    probe = subprocess.run([binary, "--h3-probe", str(port), "/healthz"], capture_output=True, text=True, timeout=10)
    assert probe.returncode == 0 and "HTTP/3 200" in probe.stderr, probe
    transaction = bytes(range(12))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        udp.sendto(struct.pack("!HHI", 0x0001, 0, 0x2112A442) + transaction, ("127.0.0.1", stun_port))
        reply, _ = udp.recvfrom(1500)
    msg_type, _, cookie = struct.unpack("!HHI", reply[:8])
    assert (msg_type, cookie, reply[8:20]) == (0x0101, 0x2112A442, transaction), reply


def assert_sigio_unblocked(proc):
    """Every server thread, including the UDP workers, must let SIGIO interrupt its receive."""
    task_dir = f"/proc/{proc.pid}/task"
    for tid in os.listdir(task_dir):
        with open(f"{task_dir}/{tid}/status") as status:
            assert not blocked_signals(status.read()) & SIGIO_BIT, f"thread {tid} blocks SIGIO"


def drain(port, deadline, outcome):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = HTTPSConnection("127.0.0.1", port, context=context, timeout=max(deadline - time.monotonic(), 0.001))
    try:
        conn.request("POST", "/admin/drain", headers={"Authorization": "Bearer fixture-token", "Connection": "close"})
        response = conn.getresponse()
        outcome.append((response.status, response.read()))
    except BaseException as err:
        outcome.append(err)
    finally:
        conn.close()


def await_exit(proc, started, deadline, request=None, outcome=None):
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.005)
    exited = proc.poll() is not None
    elapsed = time.monotonic() - started
    if request is not None:
        request.join(max(deadline - time.monotonic(), 0))
        assert not request.is_alive(), f"drain request still open {elapsed * 1000:.0f} ms after shutdown began"
        assert outcome and not isinstance(outcome[0], BaseException), outcome
        assert outcome[0][0] == 200, outcome
    assert exited, f"server still running {elapsed * 1000:.0f} ms after shutdown began"
    assert elapsed <= DRAIN_WINDOW + SLACK, f"server exited after {elapsed * 1000:.0f} ms"
    assert proc.returncode == 0, proc.returncode
    return elapsed


def assert_released(port, stun_port):
    for kind, bound in ((socket.SOCK_STREAM, port), (socket.SOCK_DGRAM, port), (socket.SOCK_DGRAM, stun_port)):
        with socket.socket(socket.AF_INET, kind) as sock:
            if kind == socket.SOCK_STREAM:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", bound))


def run(binary, how, sigio_blocked):
    proc, port, stun_port = start(binary, sigio_blocked)
    try:
        exercise(binary, port, stun_port)
        assert_sigio_unblocked(proc)
        # One absolute deadline covers the admin request and the process exit.
        started = time.monotonic()
        deadline = started + DRAIN_WINDOW + SLACK
        if how == "drain":
            outcome = []
            request = threading.Thread(target=drain, args=(port, deadline, outcome), daemon=True)
            request.start()
            elapsed = await_exit(proc, started, deadline, request, outcome)
        else:
            proc.send_signal(signal.SIGTERM)
            elapsed = await_exit(proc, started, deadline)
        assert_released(port, stun_port)
        mask = "SIGIO initially blocked" if sigio_blocked else "SIGIO unblocked"
        print(f"{how} ({mask}): server exited {elapsed * 1000:.0f} ms after shutdown began")
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="full-profile sluice-server")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    check_inherited_mask()
    for _ in range(args.rounds):
        for sigio_blocked in (False, True):
            run(args.binary, "drain", sigio_blocked)
            run(args.binary, "sigterm", sigio_blocked)


if __name__ == "__main__":
    main()
