"""Tests for Mass Assignment confirmation (no false positives on short values)."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from scanner import webvuln_scan as wv  # noqa: E402

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"  [FAIL] {name}")


class R:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text

    def json(self):
        return json.loads(self.text)


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode() if n else ""

    def _send(self, status, ctype, text):
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Html501(Quiet):
    """POST works, PUT/PATCH are unsupported: the default 501 page has '501' in it."""
    def do_POST(self):
        self._read()
        self._send(200, "text/html", "<html>ok</html>")


class SafeJson(Quiet):
    """Every write returns the same JSON, containing the value 1 but no echoed field."""
    def _w(self):
        self._read()
        self._send(200, "application/json", '{"status":"ok","id":1}')
    do_POST = do_PUT = do_PATCH = _w


class EchoJson(Quiet):
    """Vulnerable: echoes every received field back."""
    def _w(self):
        body = self._read()
        try:
            data = json.loads(body)
        except ValueError:
            data = {k: v[0] for k, v in parse_qs(body).items()}
        self._send(200, "application/json", json.dumps(data))
    do_POST = do_PUT = do_PATCH = _w


def start(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


def main():
    e = wv._mass_assignment_echoed
    check("501 error page is not an echo",
          e(R(501, "Error code: 501"), R(501, "Error code: 501"), "admin", 1) is False)
    check("unchanged JSON containing the value 1 is not an echo",
          e(R(200, '{"id":1}'), R(200, '{"id":1}'), "admin", 1) is False)
    check("JSON field echoed with the injected value is detected",
          e(R(200, '{"username":"x","admin":1}'), R(200, '{"username":"x"}'), "admin", 1) is True)
    check("nested JSON field is detected",
          e(R(200, '{"user":{"admin":true}}'), R(200, '{"user":{}}'), "admin", 1) is True)
    check("field already present in baseline is ignored",
          e(R(200, '{"admin":1}'), R(200, '{"admin":1}'), "admin", 1) is False)
    check("rejected write (status 400) is ignored",
          e(R(400, '{"admin":1}'), R(200, '{"ok":1}'), "admin", 1) is False)
    check("HTML echo of the field name is detected",
          e(R(200, "<p>admin: yes</p>"), R(200, "<p>ok</p>"), "admin", 1) is True)
    check("HTML field already in baseline is ignored",
          e(R(200, "<p>admin</p>"), R(200, "<p>admin</p>"), "admin", 1) is False)
    check("'administrator' does not match the key 'admin'",
          e(R(200, "<p>administrator</p>"), R(200, "<p>ok</p>"), "admin", 1) is False)

    s1, u1 = start(Html501)
    s2, u2 = start(SafeJson)
    s3, u3 = start(EchoJson)
    try:
        r = wv.test_mass_assignment(u1, wv._build_session())
        check("501 page on PUT/PATCH: no Mass Assignment finding", r == [])
        r = wv.test_mass_assignment(u2, wv._build_session())
        check("JSON containing the value 1 but no echo: no finding", r == [])
        r = wv.test_mass_assignment(u3, wv._build_session())
        check("vulnerable echo endpoint is still detected", len(r) >= 1)
        check("all findings are Mass Assignment",
              all(f["type"].startswith("Mass Assignment") for f in r))
    finally:
        for s in (s1, s2, s3):
            s.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
