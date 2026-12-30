#!/usr/bin/env python3
"""Regression test for the target-scope guard in agent_core.

The model chooses `path`. Before this guard, the executor built the URL as
base_url + path, so a path starting with "@" made the configured host into
userinfo and the request went to a different host. These checks make sure:

  1. path tricks that would change the destination are refused or neutralised
     (leading "@", "//host", backslashes, encoded "@", CR/LF, absolute URLs);
  2. ordinary paths, including query strings that contain "@", still work;
  3. a redirect that leaves the target is NOT followed (no request is sent to
     the other host), while an in-scope redirect still is.

Needs only `requests` (no Flask, no network beyond 127.0.0.1).
Run:  python3 test_scope_guard.py      (exits 0 = pass)
"""
import http.server
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import agent_core  # noqa: E402
from agent_core import ScopeError, build_target_url, check_in_scope  # noqa: E402

BASE = "http://127.0.0.1:5000"


def expect_blocked(path):
    try:
        url = build_target_url(BASE, path)
    except ScopeError:
        return
    raise AssertionError(f"expected ScopeError for {path!r}, got {url!r}")


def expect_host(path, want_url):
    url = build_target_url(BASE, path)
    assert url == want_url, f"{path!r} -> {url!r}, expected {want_url!r}"
    check_in_scope(BASE, url)  # must not raise


def test_path_tricks():
    # the original gap: "@" right after the authority
    expect_host("@other.example/x", BASE + "/@other.example/x")
    # no leading slash -> relative to root, never part of the authority
    expect_host("login", BASE + "/login")
    expect_host("other.example/x", BASE + "/other.example/x")
    expect_host("http://other.example/x", BASE + "/http://other.example/x")
    expect_host(":80@other.example/", BASE + "/:80@other.example/")
    # "//host" after an authority is only a path on the same host
    expect_host("//other.example/x", BASE + "//other.example/x")
    # encoded "@" stays in the path
    expect_host("/%40other.example/", BASE + "/%40other.example/")
    # "@" inside a query string is ordinary data (e.g. an e-mail address)
    expect_host("/login?email=admin@lab.local", BASE + "/login?email=admin@lab.local")
    # a backslash in the query is data (the lab's "..\\" traversal probe) ...
    expect_host("/file?name=..\\..\\etc", BASE + "/file?name=..\\..\\etc")
    # ... but backslashes in the path and control characters anywhere are refused
    expect_blocked("/\\other.example/")
    expect_blocked("\\\\other.example\\x")
    expect_blocked("/x\r\nHost: other.example")
    expect_blocked("/x\x00y")
    expect_blocked("/x\ty")
    expect_blocked(None)
    # direct scope checks
    for bad in ("http://other.example:5000/", "http://127.0.0.1:5001/", "https://127.0.0.1:5000/",
                "http://127.0.0.1:5000@other.example/", "ftp://127.0.0.1:5000/"):
        try:
            check_in_scope(BASE, bad)
        except ScopeError:
            continue
        raise AssertionError(f"check_in_scope accepted {bad!r}")
    check_in_scope("http://lab.local", "http://LAB.local:80/x")  # default port + case
    print("[1] path tricks refused or kept on the target  OK")


class _H(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        _H.seen.append(self.path)
        port = self.server.server_address[1]
        routes = {
            "/ok": (200, None),
            "/redir-in": (302, "/ok"),
            "/redir-out": (302, "http://other.example/steal"),
            "/redir-userinfo": (302, f"http://127.0.0.1:{port}@other.example/"),
            "/redir-port": (302, f"http://127.0.0.1:{port + 1}/"),
        }
        code, loc = routes.get(self.path.split("?")[0], (404, None))
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        body = b"ok" if code == 200 else b"moved"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self.do_GET()


def test_redirects():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        r = agent_core._execute_http_request(base, {"method": "GET", "path": "/redir-in"})
        assert r["status_code"] == 200 and "ok" in r["body_excerpt"], r
        assert not r.get("scope_blocked"), r
        for p in ("/redir-out", "/redir-userinfo", "/redir-port"):
            r = agent_core._execute_http_request(base, {"method": "GET", "path": p})
            assert r["status_code"] == 302 and r.get("scope_blocked"), (p, r)
            assert r.get("redirect_blocked"), (p, r)
        # POST follows the same guard
        r = agent_core._execute_http_request(base, {"method": "POST", "path": "/redir-out"})
        assert r.get("scope_blocked"), r
        # model-chosen "@" path stays on the lab server (404 there), not elsewhere
        _H.seen.clear()
        r = agent_core._execute_http_request(base, {"method": "GET", "path": "@other.example/x"})
        assert r["status_code"] == 404 and _H.seen == ["/@other.example/x"], (r, _H.seen)
        # a refused path never sends anything
        _H.seen.clear()
        r = agent_core._execute_http_request(base, {"method": "GET", "path": "/\\other.example/"})
        assert r["status_code"] == 0 and r.get("scope_blocked") and _H.seen == [], (r, _H.seen)
    finally:
        srv.shutdown()
    print("[2] off-target redirects not followed, in-scope redirects followed  OK")


if __name__ == "__main__":
    test_path_tricks()
    test_redirects()
    print("\nSCOPE GUARD OK")
