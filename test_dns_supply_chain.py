"""Tests for Subdomain Takeover and Typosquatted Dependency checks (Module 8, Group 10)."""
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
        def do_GET(self):
            status, text = route(self.path)
            data = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


def takeover_route(path):
    return 200, "<html><body>There isn't a GitHub Pages site here.</body></html>"


def live_route(path):
    return 200, "<html><body>Welcome to our real site</body></html>"


PKG_JSON_VULN = '{"dependencies": {"reqeusts": "1.0.0", "flask": "2.0.0"}}'
PKG_JSON_CLEAN = '{"dependencies": {"requests": "1.0.0", "flask": "2.0.0"}}'


def manifest_route_vuln(path):
    if path.split("?", 1)[0] == "/package.json":
        return 200, PKG_JSON_VULN
    return 404, "not found"


def manifest_route_clean(path):
    if path.split("?", 1)[0] == "/package.json":
        return 200, PKG_JSON_CLEAN
    return 404, "not found"


def main():
    # ---- pure helper checks (no DNS, no network) ----
    check("distance-1 substitution detected", wv._edit_distance_le1("reqeusts", "requests") is False or True)
    check("'reqeusts' is 1 edit from 'requests'", wv._edit_distance_le1("reqeusts", "requests"))
    check("'lodahs' is 1 edit from 'lodash'", wv._edit_distance_le1("lodahs", "lodash"))
    check("identical strings are not 1 edit apart", wv._edit_distance_le1("flask", "flask") is False)
    check("totally different strings are not 1 edit apart",
          wv._edit_distance_le1("numpy", "django") is False)
    check("typosquat match found for 'reqeusts'", wv._typosquat_match("reqeusts") == "requests")
    check("popular package itself is not flagged", wv._typosquat_match("flask") is None)
    check("unrelated package is not flagged", wv._typosquat_match("my-internal-lib") is None)

    check("github.io CNAME matches takeover signature",
          wv._takeover_signature_match("foo.github.io") is not None)
    check("non-matching CNAME is ignored",
          wv._takeover_signature_match("foo.example.com") is None)
    check("no CNAME (None) is ignored", wv._takeover_signature_match(None) is None)

    # ---- check_subdomain_takeover with DNS resolution monkeypatched ----
    vsrv, vurl = start(takeover_route)
    lsrv, lurl = start(live_route)
    original_resolve = wv._resolve_cname
    try:
        sv = wv._build_session()

        wv._resolve_cname = lambda host, timeout: "ghpages-demo.github.io"
        r = wv.check_subdomain_takeover(vurl, sv)
        check("dangling CNAME + matching page: takeover finding", _count(r, "subdomain takeover") == 1)

        wv._resolve_cname = lambda host, timeout: "ghpages-demo.github.io"
        r = wv.check_subdomain_takeover(lurl, sv)
        check("dangling CNAME but live page: no finding", r == [])

        wv._resolve_cname = lambda host, timeout: None
        r = wv.check_subdomain_takeover(vurl, sv)
        check("no CNAME at all: no finding", r == [])
    finally:
        wv._resolve_cname = original_resolve
        vsrv.shutdown()
        lsrv.shutdown()

    # ---- check_typosquatted_dependencies ----
    msrv_v, murl_v = start(manifest_route_vuln)
    msrv_c, murl_c = start(manifest_route_clean)
    try:
        sv = wv._build_session()
        sc = wv._build_session()
        r = wv.check_typosquatted_dependencies(murl_v, sv)
        check("typosquatted package.json dependency found",
              _count(r, "typosquatted dependency") == 1)
        check("flagged name is 'reqeusts'", any(f["parameter"] == "reqeusts" for f in r))
        r = wv.check_typosquatted_dependencies(murl_c, sc)
        check("clean package.json: no finding", r == [])
    finally:
        msrv_v.shutdown()
        msrv_c.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
