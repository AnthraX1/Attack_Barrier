#!/usr/bin/env python3
"""Tiny demo origin for the Attack Barrier lab.

Serves a real homepage, a no-op login form, and a few routes. Distinctive
bodies on /.git/HEAD and /.env exist so the proxy lab can prove those paths
are answered locally and never forwarded. Credentials are not stored.
"""

from __future__ import annotations

import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ORIGIN_MARKER = "DEMO-ORIGIN-HOMEPAGE"
GIT_MARKER = "ORIGIN-GIT-HEAD-SHOULD-NOT-APPEAR"
ENV_MARKER = "ORIGIN-ENV-SHOULD-NOT-APPEAR"

HOME_PAGE = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Acme Demo Intranet</title>
</head>
<body>
  <h1>Acme Demo Intranet</h1>
  <p id="origin-marker">{ORIGIN_MARKER}</p>
  <nav>
    <a href="/">Home</a>
    <a href="/about">About</a>
    <a href="/login">Sign in</a>
    <a href="/health">Health</a>
  </nav>
  <form method="post" action="/login">
    <label>Username <input name="user" autocomplete="username"></label>
    <label>Password <input type="password" name="pass" autocomplete="current-password"></label>
    <button type="submit">Sign in</button>
  </form>
  <p>Demo login is a no-op. Credentials are not stored.</p>
</body>
</html>
"""

ABOUT_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>About — Acme Demo</title>
</head>
<body>
  <h1>About</h1>
  <p>Demo origin behind Attack Barrier. Real route, no JavaScript.</p>
  <p><a href="/">Home</a></p>
</body>
</html>
"""

LOGIN_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Sign in — Acme Demo</title>
</head>
<body>
  <h1>Sign in</h1>
  <form method="post" action="/login">
    <label>Username <input name="user" autocomplete="username"></label>
    <label>Password <input type="password" name="pass" autocomplete="current-password"></label>
    <button type="submit">Sign in</button>
  </form>
  <p>This form does nothing harmful. Posted credentials are discarded.</p>
</body>
</html>
"""

LOGIN_RESULT = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Sign in — Acme Demo</title>
</head>
<body>
  <h1>Demo login is a no-op</h1>
  <p>No credentials were stored.</p>
  <p><a href="/">Home</a></p>
</body>
</html>
"""

NOT_FOUND = "Not Found\n"


class OriginHandler(BaseHTTPRequestHandler):
    server_version = "AcmeDemo/1.0"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _html(self, status: int, text: str) -> None:
        self._send(status, text.encode("utf-8"), "text/html; charset=utf-8")

    def _text(self, status: int, text: str) -> None:
        self._send(status, text.encode("utf-8"), "text/plain; charset=utf-8")

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._html(200, HOME_PAGE)
            return
        if path == "/about":
            self._html(200, ABOUT_PAGE)
            return
        if path == "/login":
            self._html(200, LOGIN_PAGE)
            return
        if path == "/health":
            self._text(200, "ok\n")
            return
        if path == "/.git/HEAD":
            self._text(200, GIT_MARKER + "\n")
            return
        if path == "/.env":
            self._text(200, ENV_MARKER + "\n")
            return
        self._text(404, NOT_FOUND)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or "0")
        if length > 0:
            # Discard the body. Do not log or store posted credentials.
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        if path == "/login":
            self._html(200, LOGIN_RESULT)
            return
        self._text(404, NOT_FOUND)

    def do_HEAD(self) -> None:
        self.do_GET()


def main() -> None:
    bind = os.environ.get("ORIGIN_BIND", "0.0.0.0:9000")
    if ":" in bind:
        host, port_s = bind.rsplit(":", 1)
    else:
        host, port_s = "0.0.0.0", bind
    port = int(port_s)
    httpd = ThreadingHTTPServer((host, port), OriginHandler)
    print("demo origin listening on %s:%d" % (host, port), flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
