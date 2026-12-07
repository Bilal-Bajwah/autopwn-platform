"""Tests for API & Auth Hardening Gaps (Module 8, Group 9)."""
import json
import os
import sys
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


def _count(findings, needle):
    return len([f for f in findings if needle.lower() in f["type"].lower()])


def start(route):
    class H(BaseHTTPRequestHandler):
        def _do(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode() if length else ""
            status, headers, text = route(self.path, body)
            data = text.encode()
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _do

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


DOM_XSS_PAGE = """<html><head><script>
var h = location.hash.substring(1);
document.getElementById('out').innerHTML = h;
</script></head><body><div id="out"></div></body></html>"""

CLEAN_PAGE = """<html><head><script>
var h = location.hash.substring(1);
document.getElementById('out').textContent = h;
</script></head><body><div id="out"></div></body></html>"""

_rl_count = {"n": 0}


def vuln_route(path, body):
    p = path.split("?", 1)[0]
    if p == "/forgot-password":
        return 200, [("Content-Type", "application/json")], '{"reset_token": "482913"}'
    if p == "/graphql":
        return 200, [("Content-Type", "application/json")], json.dumps(
            {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}})
    if p == "/":
        _rl_count["n"] += 1
        return 200, [("Content-Type", "text/html")], DOM_XSS_PAGE
    return 404, [], "not found"


_clean_rl = {"n": 0}


def clean_route(path, body):
    p = path.split("?", 1)[0]
    if p == "/forgot-password":
        return 200, [("Content-Type", "application/json")], \
            '{"reset_token": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"}'
    if p == "/graphql":
        return 404, [], "not found"
    if p == "/":
        _clean_rl["n"] += 1
        if _clean_rl["n"] > 5:
            return 429, [], "Too Many Requests"
        return 200, [("Content-Type", "text/html")], CLEAN_PAGE
    return 404, [], "not found"


def main():
    check("digits-only token is weak", wv._reset_token_is_weak("482913") is not None)
    check("short token is weak", wv._reset_token_is_weak("abc123") is not None)
    check("long hex token is not weak",
          wv._reset_token_is_weak("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6") is None)
    check("None token is None", wv._reset_token_is_weak(None) is None)

    vsrv, vurl = start(vuln_route)
    csrv, curl = start(clean_route)
    old_burst = wv.CFG.get("rate_limit_burst")
    wv.CFG["rate_limit_burst"] = 5
    try:
        sv = wv._build_session()
        sc = wv._build_session()

        r = wv.check_password_reset_token_weakness(vurl, sv)
        check("weak reset token found", _count(r, "password reset token") == 1)
        check("clean site: no reset token finding",
              wv.check_password_reset_token_weakness(curl, sc) == [])

        r = wv.check_graphql_introspection(vurl, sv)
        check("GraphQL introspection found", _count(r, "graphql introspection") == 1)
        check("clean site: no GraphQL finding",
              wv.check_graphql_introspection(curl, sc) == [])

        r = wv.check_dom_xss_sinks(vurl, sv)
        check("DOM XSS sink found", _count(r, "dom xss sink") == 1)
        check("clean site (textContent): no DOM XSS finding",
              wv.check_dom_xss_sinks(curl, sc) == [])

        r = wv.check_missing_rate_limiting(vurl, sv)
        check("no throttling: rate-limiting finding", _count(r, "missing rate limiting") == 1)
        r = wv.check_missing_rate_limiting(curl, sc)
        check("throttled site (429 after 5): no rate-limiting finding", r == [])
    finally:
        if old_burst is None:
            wv.CFG.pop("rate_limit_burst", None)
        else:
            wv.CFG["rate_limit_burst"] = old_burst
        vsrv.shutdown()
        csrv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
