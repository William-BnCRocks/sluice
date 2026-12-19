"""Hold 1024 incomplete requests on accepted sockets, then release one slot."""
from contextlib import ExitStack
from http.client import HTTPResponse
import os
import resource
import select
import socket
import subprocess
import sys
import time


CAPACITY = 1024
# Allow for the queued client, stdio, the pipe, the listener and runtime descriptors.
REQUIRED_FDS = CAPACITY + 16


def accepted(server):
    if server.poll() is not None:
        raise RuntimeError(f"listener exited early with status {server.returncode}")
    directory = f"/proc/{server.pid}/fd"
    # Exclude the fixture's single listening socket.
    return sum(os.readlink(f"{directory}/{fd}").startswith("socket:")
               for fd in os.listdir(directory)) - 1


def check_reply(sock, index, deadline):
    sock.settimeout(remaining(deadline))
    with HTTPResponse(sock) as response:
        response.begin()
        expected = str(index).encode()
        if response.status != 200 or response.length != len(expected) or response.read() != expected:
            raise AssertionError(f"unexpected response for client {index}")
    if sock.recv(1):
        raise AssertionError(f"extra data for client {index}")


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("listener capacity test timed out")
    return seconds


def exercise(server, stack):
    poller = select.poll()
    poller.register(server.stdout, select.POLLIN)
    if not poller.poll(30_000):
        raise TimeoutError("listener did not start")
    port = int(os.read(server.stdout.fileno(), 16))
    poller.unregister(server.stdout)

    deadline = time.monotonic() + 90

    def connect(index):
        sock = stack.enter_context(socket.create_connection(("127.0.0.1", port), remaining(deadline)))
        poller.register(sock, select.POLLIN)
        sock.sendall(f"GET /echo/{index} HTTP/1.1\r\nHost: localhost\r\n".encode())
        return sock

    clients = [connect(i) for i in range(CAPACITY)]
    barrier = time.monotonic() + 30
    while (count := accepted(server)) != CAPACITY:
        if count > CAPACITY or time.monotonic() >= barrier:
            raise AssertionError(f"accepted {count} of {CAPACITY} clients")
        if poller.poll(20):
            raise AssertionError("response or disconnect before request completion")

    queued = connect(CAPACITY)
    queued.sendall(b"\r\n")
    if poller.poll(250) or accepted(server) != CAPACITY:
        raise AssertionError("listener did not hold capacity with an extra request queued")

    clients[0].sendall(b"\r\n")
    check_reply(clients[0], 0, deadline)
    check_reply(queued, CAPACITY, deadline)
    for sock in clients[1:]:
        sock.sendall(b"\r\n")
    for i, sock in enumerate(clients[1:], 1):
        check_reply(sock, i, deadline)
    if server.wait(timeout=remaining(deadline)) != 0:
        raise RuntimeError(f"listener exited with status {server.returncode}")


def main():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < REQUIRED_FDS:
        sys.exit(f"listener capacity test: raise the hard RLIMIT_NOFILE from {hard} "
                 f"to at least {REQUIRED_FDS} and rerun")
    if soft != resource.RLIM_INFINITY and soft < REQUIRED_FDS:
        resource.setrlimit(resource.RLIMIT_NOFILE, (REQUIRED_FDS, hard))
    with subprocess.Popen([sys.argv[1]], stdout=subprocess.PIPE) as server, ExitStack() as stack:
        try:
            exercise(server, stack)
        finally:
            if server.poll() is None:
                server.kill()


if __name__ == "__main__":
    main()
