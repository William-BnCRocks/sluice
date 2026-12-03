"""Check that idle HTTP/3 and STUN UDP workers stop within the 500 ms drain window."""
import argparse
from http.client import HTTPSConnection
import re
import signal
import socket
import ssl
import struct
import subprocess
import time


DRAIN_WINDOW = 0.5
# Process exit and the wait below each add a little scheduler latency.
SLACK = 0.25
BUDGET = 3


def stop(proc):
    if proc.poll() is None:
        proc.kill()
        proc.wait()


def start(binary):
    proc = subprocess.Popen([binary, "--port", "0", "--admin-token", "fixture-token", "--h3-max", str(BUDGET),
                             "--stun-max", str(BUDGET), "--stun-port", "0"], stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stderr.readline()
        match = re.search(r"listening on https://127\.0\.0\.1:(\d+) .*h3_max=(\d+) stun_max=(\d+)@(\d+)", line)
        assert match, line
        assert match.group(2) == match.group(3) == str(BUDGET), line
        return proc, int(match.group(1)), int(match.group(4))
    except BaseException:
        stop(proc)
        raise


def exercise(binary, port, stun_port):
    """Serve one datagram exchange on each worker, which then waits idle for the next."""
    probe = subprocess.run([binary, "--h3-probe", str(port), "/healthz"], capture_output=True, text=True, timeout=10)
    assert probe.returncode == 0 and "HTTP/3 200" in probe.stderr, probe
    transaction = bytes(range(12))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        udp.sendto(struct.pack("!HHI", 0x0001, 0, 0x2112A442) + transaction, ("127.0.0.1", stun_port))
        reply, _ = udp.recvfrom(1500)
    msg_type, _, cookie = struct.unpack("!HHI", reply[:8])
    assert (msg_type, cookie, reply[8:20]) == (0x0101, 0x2112A442, transaction), reply


def drain(port):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
    try:
        conn.request("POST", "/admin/drain", headers={"Authorization": "Bearer fixture-token", "Connection": "close"})
        response = conn.getresponse()
        assert response.status == 200, (response.status, response.read())
        response.read()
    finally:
        conn.close()


def await_exit(proc, started):
    deadline = started + DRAIN_WINDOW + SLACK
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.005)
    elapsed = time.monotonic() - started
    assert proc.poll() is not None, f"server still running {elapsed * 1000:.0f} ms after shutdown began"
    assert elapsed <= DRAIN_WINDOW + SLACK, f"server exited after {elapsed * 1000:.0f} ms"
    assert proc.returncode == 0, proc.returncode
    return elapsed


def assert_released(port, stun_port):
    for kind, bound in ((socket.SOCK_STREAM, port), (socket.SOCK_DGRAM, port), (socket.SOCK_DGRAM, stun_port)):
        with socket.socket(socket.AF_INET, kind) as sock:
            if kind == socket.SOCK_STREAM:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", bound))


def run(binary, how):
    proc, port, stun_port = start(binary)
    try:
        exercise(binary, port, stun_port)
        started = time.monotonic()
        if how == "drain":
            drain(port)
        else:
            proc.send_signal(signal.SIGTERM)
        elapsed = await_exit(proc, started)
        assert_released(port, stun_port)
        print(f"{how}: idle h3 and stun workers exited in {elapsed * 1000:.0f} ms")
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="full-profile sluice-server")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    for _ in range(args.rounds):
        run(args.binary, "drain")
        run(args.binary, "sigterm")


if __name__ == "__main__":
    main()
