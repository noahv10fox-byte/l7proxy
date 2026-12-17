import http.server
import json
import socket
import threading
import time
import urllib.request

from l7proxy.proxy import Proxy
from l7proxy.rules import Rule, RuleSet


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _start_backend(port):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"backend-ok")
        def log_message(self, *a):
            pass
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def test_allow():
    bp = _free_port()
    pp = _free_port()
    backend = _start_backend(bp)
    proxy = Proxy(f"http://127.0.0.1:{bp}", RuleSet(), ("127.0.0.1", pp))
    proxy.start(block=False)
    time.sleep(0.3)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{pp}/hello") as r:
            assert r.status == 200
            assert r.read() == b"backend-ok"
    finally:
        proxy.stop()
        backend.shutdown()


def test_deny_rule():
    bp = _free_port()
    pp = _free_port()
    backend = _start_backend(bp)
    rs = RuleSet([Rule(action="deny", path="/secret*")])
    proxy = Proxy(f"http://127.0.0.1:{bp}", rs, ("127.0.0.1", pp))
    proxy.start(block=False)
    time.sleep(0.3)
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{pp}/secret/data")
            raised = False
        except urllib.error.HTTPError as e:
            raised = True
            assert e.code == 403
        assert raised
    finally:
        proxy.stop()
        backend.shutdown()