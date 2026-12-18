"""Check route-local request filtering with an H2-enabled sluice-server and Python h2."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from socketserver import ThreadingTCPServer
from tempfile import TemporaryDirectory
from threading import Thread

from head_parity import HOST, request
from ipv6_proxy import H2Origin, HttpOrigin, tls
from static_cors import service


def check(port, protocol, path, drop):
    fields = [("x_client", "first"), ("_leading", "second"), ("trailing_", "third"),
              ("x-client", "keep_this"), ("x-forwarded-for", "192.0.2.1")]
    if protocol == "http/1.1":
        fields += [("X_ClIeNt", "last"), ("X-Hop", "hidden"), ("Connection", "x-hop")]
    status, _, body = request(port, protocol, path, fields)
    assert status == 200, (protocol, path, status, body)
    headers = json.loads(body)["headers"]
    expected = [] if drop else [[k.lower(), v] for k, v in fields if "_" in k]
    assert [pair for pair in headers if "_" in pair[0]] == expected, headers
    assert [v for k, v in headers if k == "x-client"] == ["keep_this"], headers
    assert [v for k, v in headers if k == "x-forwarded-for"] == ["127.0.0.1"], headers
    assert "x-hop" not in dict(headers), headers
    assert dict(headers)[":authority" if path == "/h2c" else "host"] == HOST, headers


def admin(port, document=None, headers=None, expected=200):
    with closing(HTTPSConnection("127.0.0.1", port, context=tls("http/1.1"), timeout=5)) as conn:
        auth = {"Authorization": "Bearer fixture"}
        if document is None:
            conn.request("GET", "/admin/routes", headers=auth)
        else:
            conn.request("POST", "/admin/routes/apply", document, {**auth, **headers})
        response = conn.getresponse()
        body = response.read()
        assert response.status == expected, (response.status, body)
        return response.headers.get("ETag"), body


def run(binary):
    with ExitStack() as stack:
        http = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), HttpOrigin))
        h2c = stack.enter_context(ThreadingTCPServer(("127.0.0.1", 0), H2Origin))
        h2c.daemon_threads = True
        for server in (http, h2c):
            worker = Thread(target=server.serve_forever, args=(.05,), daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(server.shutdown)

        def routes(**policy):
            base = dict(host=HOST, upstream_host="127.0.0.1", upstream_port=http.server_port)
            return json.dumps({"routes": [
                dict(base, path_prefix="/"),
                dict(base, path_prefix="/h1", **policy),
                dict(base, path_prefix="/h2c", upstream_port=h2c.server_address[1], upstream_h2c=True, **policy),
            ]}).encode()

        directory = Path(stack.enter_context(TemporaryDirectory()))
        table = directory / "routes.json"
        table.write_bytes(routes())
        port = stack.enter_context(service(binary, directory, None, routes=table))

        def verify(drop):
            for protocol in ("http/1.1", "h2"):
                check(port, protocol, "/h1", drop)
                check(port, protocol, "/h2c", drop)
                check(port, protocol, "/unchanged", False)

        tag, current = admin(port)
        assert current == routes()
        verify(False)
        for operation, drop in (("enable", True), ("disable", False)):
            candidate = routes(drop_underscore_headers=drop)
            headers = {"If-Match": tag, "Idempotency-Key": operation}
            admin(port, candidate, headers)
            tag, current = admin(port)
            assert current == candidate
            if drop:
                admin(port, routes(drop_underscore_headers="false"),
                      {"If-Match": tag, "Idempotency-Key": "invalid"}, expected=400)
                assert admin(port) == (tag, current)
            verify(drop)
        print("PASS upstream header policy across HTTP/1.1, HTTP/2, h2c and route replacement")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    run(parser.parse_args().binary)
