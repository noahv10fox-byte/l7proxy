"""HTTP reverse proxy and firewall."""

from __future__ import annotations

import http.client
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from .rules import RuleSet


class RateLimiter:
    def __init__(self, max_requests: int = 100, window: float = 60.0):
        self.max_requests = max_requests
        self.window = window
        self._buckets: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            bucket = self._buckets.setdefault(key, [])
            bucket[:] = [t for t in bucket if now - t < self.window]
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True


class Proxy:
    def __init__(self, backend: str, ruleset: RuleSet | None = None, listen: tuple[str, int] = ("127.0.0.1", 8080)):
        self.backend = backend.rstrip("/")
        self.ruleset = ruleset or RuleSet()
        self.listen = listen
        self.rate_limiter = RateLimiter()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _backend_parts(self):
        parsed = urllib.parse.urlsplit(self.backend)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return host, port, parsed.scheme == "https"

    def start(self, block: bool = True):
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                src_ip = self.client_address[0]
                headers = {k: v for k, v in self.headers.items()}
                request = {
                    "method": self.command,
                    "path": self.path,
                    "headers": headers,
                    "src_ip": src_ip,
                }
                for rule in proxy.ruleset.rules:
                    if rule.rate_limit and rule.matches(request):
                        if not proxy.rate_limiter.allow(src_ip):
                            self.send_response(429)
                            self.end_headers()
                            self.wfile.write(b"rate limited")
                            return
                action = proxy.ruleset.evaluate(request)
                if action == "deny":
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"forbidden")
                    return
                host, port, tls = proxy._backend_parts()
                conn_cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
                conn = conn_cls(host, port, timeout=10)
                try:
                    length = int(self.headers.get("Content-Length", 0))
                    body = self.rfile.read(length) if length else None
                    conn.request(self.command, self.path, body=body, headers=headers)
                    resp = conn.getresponse()
                    self.send_response(resp.status)
                    for k, v in resp.getheaders():
                        if k.lower() not in ("transfer-encoding",):
                            self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(resp.read())
                finally:
                    conn.close()

            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def do_PUT(self):
                self._handle()

            def do_DELETE(self):
                self._handle()

            def log_message(self, *args):
                return

        self._server = ThreadingHTTPServer(self.listen, Handler)
        if block:
            self._server.serve_forever()
        else:
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=5)