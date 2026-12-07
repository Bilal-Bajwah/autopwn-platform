"""Tests for Security Misconfiguration gap checks (Module 8, Group 8)."""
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
            status, headers, text = route(self.command, self.path, dict(self.headers))
            data = text.encode()
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_TRACE = _do

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


def vuln_route(method, path, headers):
    p = path.split("?", 1)[0]
    if method == "TRACE":
        return 200, [("Content-Type", "message/http")], \
            "TRACE / HTTP/1.1\n" + "\n".join(f"{k}: {v}" for k, v in headers.items())
    if p == "/":
        return 200, [("Content-Type", "text/html")], \
            "<html><head><title>Welcome to nginx!</title></head><body>ok</body></html>"
    if p == "/uploads/":
        return 200, [("Content-Type", "text/html")], \
            ("<html><head><title>Index of /uploads</title></head><body>"
             "<h1>Index of /uploads</h1><a href=\"../\">Parent Directory</a></body></html>")
    if p == "/crossdomain.xml":
        return 200, [("Content-Type", "text/xml")], \
            '<cross-domain-policy><allow-access-from domain="*" /></cross-domain-policy>'
    return 404, [], "not found"


def clean_route(method, path, headers):
    # catch-all: answers 200 for every path and every method, never echoes
    return 200, [("Content-Type", "text/html")], "<html>catch-all page</html>"


def main():
    check("open crossdomain wildcard detected",
          wv._cross_domain_is_open('<allow-access-from domain="*"/>'))
    check("restricted crossdomain is not flagged",
          not wv._cross_domain_is_open('<allow-access-from domain="example.com"/>'))
    check("clientaccesspolicy wildcard detected",
          wv._cross_domain_is_open('<domain uri="*"/>'))

    vsrv, vurl = start(vuln_route)
    csrv, curl = start(clean_route)
    try:
        sv = wv._build_session()
        sc = wv._build_session()

        r = wv.check_directory_listing(vurl, sv)
        check("directory listing found", _count(r, "directory listing") == 1)
        check("directory listing: exactly 1 finding", len(r) == 1)
        check("clean site (catch-all): no directory listing",
              wv.check_directory_listing(curl, sc) == [])

        r = wv.check_http_trace(vurl, sv)
        check("TRACE enabled found", _count(r, "http trace") == 1)
        check("TRACE: exactly 1 finding", len(r) == 1)
        check("clean site (200 without echo): no TRACE finding",
              wv.check_http_trace(curl, sc) == [])

        r = wv.check_cross_domain_policy(vurl, sv)
        check("permissive cross-domain policy found",
              _count(r, "cross-domain policy") == 1)
        check("cross-domain: exactly 1 finding", len(r) == 1)
        check("clean site: no cross-domain finding",
              wv.check_cross_domain_policy(curl, sc) == [])

        r = wv.check_default_server_page(vurl, sv)
        check("default nginx page found", _count(r, "default server page") == 1)
        check("clean site: no default page finding",
              wv.check_default_server_page(curl, sc) == [])
    finally:
        vsrv.shutdown()
        csrv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
