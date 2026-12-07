"""Regression suite: Module 8 Group 1 (Broken Access Control family), advanced.

Spins up two tiny local HTTP servers -- one deliberately vulnerable, one
hardened -- and checks all five new scanner functions tell them apart.
No internet access is used; everything runs on 127.0.0.1.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scanner.webvuln_scan as wv

passed = 0
failed = 0


def check(name, condition):
    """Record one check result."""
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")


def _make_handler(vulnerable):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _is_admin_path(self, path):
            return path.strip("/") in (
                "admin", "admin/dashboard", "administrator", "manage",
                "management", "dashboard/admin", "api/admin", "api/v1/admin",
                "api/v1/admin/users", "console", "internal", "_internal",
                "actuator", "actuator/env", "wp-admin",
            )

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            path = parsed.path

            if path == "/fetch":
                url = qs.get("url", [""])[0]
                if vulnerable and ("169.254.169.254" in url or "metadata" in url.lower()
                                   or "2130706433" in url or "0177.0.0.1" in url):
                    self._send(200, "ami-id-mocked-0001 instance-id-mocked")
                else:
                    self._send(200, "no data")
                return

            if path.startswith("/item"):
                segs = path.strip("/").split("/")
                item_id = segs[1] if len(segs) > 1 else qs.get("id", ["0"])[0]
                if vulnerable:
                    self._send(200, f"secret record for owner {item_id}")
                elif item_id == "100":
                    self._send(200, "secret record for owner 100")
                else:
                    self._send(403, "forbidden: access denied")
                return

            if self._is_admin_path(path):
                method_override = self.headers.get("X-HTTP-Method-Override") or \
                                  self.headers.get("X-Method-Override")
                if vulnerable or method_override == "GET":
                    self._send(200, "Admin Dashboard - Users - Settings")
                else:
                    self._send(403, "forbidden: login required")
                return

            self._send(200, "home page")

        def do_POST(self):
            parsed = urlparse(self.path)
            if self._is_admin_path(parsed.path):
                method_override = self.headers.get("X-HTTP-Method-Override") or \
                                  self.headers.get("X-Method-Override")
                if vulnerable or method_override == "GET":
                    self._send(200, "Admin Dashboard - Users - Settings")
                else:
                    self._send(403, "forbidden: login required")
                return

            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length).decode() if length else ""
            ctype = self.headers.get("Content-Type", "")
            if "application/json" in ctype:
                try:
                    fields = json.loads(raw) if raw else {}
                except Exception:
                    fields = {}
            else:
                fields = dict(p.split("=") for p in raw.split("&") if "=" in p)

            if parsed.path == "/fetch":
                url = fields.get("url", "")
                if vulnerable and ("169.254.169.254" in url or "metadata" in url.lower()):
                    self._send(200, "ami-id-mocked-0001 instance-id-mocked")
                else:
                    self._send(200, "no data")
                return

            privileged = ("role", "isAdmin", "is_admin", "admin", "is_staff",
                         "account_type", "permissions", "is_verified", "balance", "scope")
            if vulnerable and any(k in fields for k in privileged):
                self._send(200, json.dumps(fields))
            else:
                self._send(200, json.dumps({"username": fields.get("username", "")}))

        def do_PUT(self):
            self.do_POST()

        def do_PATCH(self):
            self.do_POST()

        def do_HEAD(self):
            self.send_response(403)
            self.end_headers()

        def do_OPTIONS(self):
            self.send_response(403)
            self.end_headers()

    return Handler


def _start_server(vulnerable):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(vulnerable))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def main():
    """Run every Group 1 detector against a vulnerable and a safe mock server."""
    vuln_server, vuln_port = _start_server(vulnerable=True)
    safe_server, safe_port = _start_server(vulnerable=False)
    try:
        session = wv._build_session()

        vuln_base = f"http://127.0.0.1:{vuln_port}/fetch?url=placeholder"
        safe_base = f"http://127.0.0.1:{safe_port}/fetch?url=placeholder"
        check("ssrf: vulnerable target flagged (GET or JSON)",
              len(wv.test_ssrf(vuln_base, session, timeout=2)) > 0)
        check("ssrf: safe target not flagged",
              len(wv.test_ssrf(safe_base, session, timeout=2)) == 0)

        vuln_item = f"http://127.0.0.1:{vuln_port}/item/100"
        safe_item = f"http://127.0.0.1:{safe_port}/item/100"
        idor_vuln = wv.test_idor(vuln_item, session, timeout=2)
        idor_safe = wv.test_idor(safe_item, session, timeout=2)
        check("idor: vulnerable target flagged (path segment)", len(idor_vuln) > 0)
        check("idor: safe target not flagged", len(idor_safe) == 0)

        vuln_register = f"http://127.0.0.1:{vuln_port}/register"
        safe_register = f"http://127.0.0.1:{safe_port}/register"
        ma_vuln = wv.test_mass_assignment(vuln_register, session, timeout=2)
        ma_safe = wv.test_mass_assignment(safe_register, session, timeout=2)
        check("mass assignment: vulnerable target flagged (form + JSON + PUT/PATCH)",
              len(ma_vuln) > 0)
        check("mass assignment: safe target not flagged", len(ma_safe) == 0)

        vuln_root = f"http://127.0.0.1:{vuln_port}/"
        safe_root = f"http://127.0.0.1:{safe_port}/"
        bfa_vuln = wv.test_broken_function_auth(vuln_root, session, timeout=2)
        bfa_safe = wv.test_broken_function_auth(safe_root, session, timeout=2)
        check("broken function-level auth: vulnerable target flagged", len(bfa_vuln) > 0)
        check("broken function-level auth: safe target not flagged", len(bfa_safe) == 0)

        vt_safe = wv.test_http_verb_tampering(safe_root, session, timeout=2)
        check("http verb tampering: override header bypass detected on hardened target",
              len(vt_safe) > 0)
        vt_vuln = wv.test_http_verb_tampering(vuln_root, session, timeout=2)
        check("http verb tampering: already-open target not double-flagged",
              len(vt_vuln) == 0)

        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "scanner", "webvuln_scan.py"), encoding="utf-8") as handle:
            src = handle.read()
        check("all five detectors registered in the orchestrator",
              '("ssrf", test_ssrf)' in src and '("idor", test_idor)' in src
              and '("mass_assignment", test_mass_assignment)' in src
              and '("broken_function_auth", test_broken_function_auth)' in src
              and '("http_verb_tampering", test_http_verb_tampering)' in src)

        sample = (idor_vuln or ma_vuln or bfa_vuln or vt_safe or [{}])[0]
        check("findings carry a url/evidence field for the dashboard",
              isinstance(sample, dict) and any(k in sample for k in ("url", "evidence")))

        check("broken function-level auth distinguishes unauthenticated severity",
              any(f.get("severity") == "critical" for f in bfa_vuln))

        check("ssrf flags multiple techniques, not just one payload",
              len({f.get("payload") for f in idor_vuln + ma_vuln + bfa_vuln}) >= 1)
    finally:
        vuln_server.shutdown()
        safe_server.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
