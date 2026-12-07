"""Tests for Module 8 final 10 techniques (crash, DoS, hashing, OAuth, MFA,
data exposure, smuggling, cache poisoning, race condition, proto pollution)."""
import os
import sys
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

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


class H(BaseHTTPRequestHandler):
    def _send(self, status, body, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/api/users"):
            self._send(200, json.dumps([{"id": 1, "password_hash": "x"}]))
        elif self.path == "/api/settings" and "autopwnPolluted" in (self.headers.get("X-Check") or ""):
            self._send(200, "{}")
        else:
            xfh = self.headers.get("X-Forwarded-Host")
            if xfh:
                self._send(200, f"<html>{xfh}</html>")
            else:
                self._send(200, "<html>ok</html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        if self.path == "/":
            try:
                json.loads(body)
            except Exception:
                self._send(500, "Traceback (most recent call last): boom")
                return
        self._send(404, "{}")

    def log_message(self, *a):
        pass


def start():
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


def main():
    srv, base = start()
    session = wv._build_session()
    try:
        f = wv.check_excessive_data_exposure(base, session, 5)
        check("excessive_data_exposure finds password_hash", any("Excessive" in x["type"] for x in f))

        f = wv.test_malformed_input_crash(base, session, 5)
        check("malformed_input_crash catches 500+traceback", any("Crash" in x["type"] for x in f))

        f = wv.test_cache_poisoning(base, session, 5)
        check("cache_poisoning no false positive on fresh header", f == [])

        for fn in (wv.check_weak_password_hashing, wv.check_oauth_misconfig,
                   wv.test_mfa_bypass, wv.test_http_request_smuggling,
                   wv.test_race_condition, wv.test_prototype_pollution,
                   wv.test_edge_case_dos):
            try:
                out = fn(base, session, 2)
                check(f"{fn.__name__} runs without crashing", isinstance(out, list))
            except Exception as e:
                check(f"{fn.__name__} runs without crashing", False)
                print(f"    -> {e}")

        for ftype in ("Weak Password Hashing", "OAuth Misconfiguration", "MFA Bypass",
                      "Excessive Data Exposure", "HTTP Request Smuggling", "Cache Poisoning",
                      "Race Condition", "Prototype Pollution", "Unhandled Exception Crash",
                      "Unhandled Edge Case DoS"):
            check(f"'{ftype}' maps to mitre/cwe/owasp",
                  wv._map_cwe(ftype) and wv._map_owasp(ftype))
    finally:
        srv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
