"""Tests for the extra 10 techniques from the 35-item list (Module 8 extension):
cache deception, clickjacking, API versioning, cloud storage, DNS zone transfer,
Docker misconfig, workflow step-skip, price manipulation, prompt/LLM injection."""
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
    def _send(self, status, body, ctype="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        marker = self.headers.get("X-Autopwn-Marker")
        if self.path.startswith("/profile/nonexistent.css"):
            if marker:
                _CACHE[self.path] = marker
                self._send(200, marker)
            elif self.path in _CACHE:
                self._send(200, _CACHE[self.path])
            else:
                self._send(404, "{}")
        elif self.path.startswith("/checkout/confirm"):
            self._send(200, "Thank you, your order is confirmed!")
        elif self.path == "/":
            self._send(200, "<html>ok</html>")
        else:
            self._send(404, "{}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            body = {}
        if self.path.startswith("/cart/add"):
            price = body.get("price", 1)
            if price <= 0:
                self._send(200, "{}")
            else:
                self._send(200, "{}")
        else:
            self._send(404, "{}")

    def log_message(self, *a):
        pass


_CACHE = {}


def start():
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


def main():
    srv, base = start()
    session = wv._build_session()
    try:
        f = wv.check_cache_deception(base, session, 5)
        check("cache_deception detects leaked marker", any("Cache Deception" in x["type"] for x in f))

        f = wv.check_clickjacking(base, session, 5)
        check("clickjacking flags missing X-Frame-Options", any("Clickjacking" in x["type"] for x in f))

        f = wv.test_workflow_step_skip(base, session, 5)
        check("workflow_step_skip flags direct final-step access",
              any("Workflow Step-Skip" in x["type"] for x in f))

        f = wv.test_price_quantity_manipulation(base, session, 5)
        check("price_quantity_manipulation flags accepted negative price",
              any("Price/Quantity" in x["type"] for x in f))

        for fn in (wv.check_api_versioning_exposure, wv.check_cloud_storage_misconfig,
                   wv.check_dns_zone_transfer, wv.check_docker_misconfig,
                   wv.check_prompt_injection, wv.check_llm_output_injection):
            try:
                out = fn(base, session, 2)
                check(f"{fn.__name__} runs without crashing", isinstance(out, list))
            except Exception as e:
                check(f"{fn.__name__} runs without crashing", False)
                print(f"    -> {e}")

        for ftype in ("Cache Deception", "Clickjacking", "API Versioning Exposure",
                      "Cloud Storage Misconfiguration", "DNS Zone Transfer",
                      "Container/Docker Misconfiguration", "Workflow Step-Skip Abuse",
                      "Price/Quantity Manipulation", "Prompt Injection",
                      "LLM Output Injection Surface"):
            check(f"'{ftype}' maps to cwe/owasp", wv._map_cwe(ftype) and wv._map_owasp(ftype))
    finally:
        srv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
