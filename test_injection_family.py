"""Tests for Module 8 Group 5: injection family checks."""
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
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


def _types(findings):
    return [str(f.get("type", "")).lower() for f in findings]


def _has(findings, needle):
    return any(needle in t for t in _types(findings))


class _Quiet(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


def make_handler(routes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            status, headers, out = routes(self.path, self.headers, body)
            data = out.encode()
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _serve
        do_POST = _serve

    return Handler


def start(routes):
    server = _Quiet(("127.0.0.1", 0), make_handler(routes))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def vuln_route(path, headers, body):
    p = path.split("?", 1)
    query = p[1] if len(p) > 1 else ""
    host = headers.get("Host", "")
    xfh = headers.get("X-Forwarded-Host", "")
    import urllib.parse as _up
    decoded_query = _up.unquote(query)
    if chr(10) in decoded_query and "X-Injected" in decoded_query:
        return 200, [("X-Injected", "autopwn")], "ok"


    if "/reset" in p[0] and body:
        return 200, [], f"Click http://{host}/reset?t=abc to reset your password."

    if headers.get("Content-Type", "").startswith("application/xml"):
        if "ENTITY xxe" in body:
            return 200, [], "root:x:0:0:root:/root:/bin/bash\n"
        return 400, [], "ok"

    if "q=" in query:
        import urllib.parse
        val = urllib.parse.unquote_plus(query.split("q=", 1)[1].split("&")[0])
        if "*)(uid=*" in val or "*()|" in val:
            return 200, [], "<html>short</html>"
        if val == "autopwn_ldap_baseline" or val == "autopwn_xpath_baseline":
            return 200, [], "<html>normal page with some content here</html>"
        if val == "' or '1'='1":
            return 200, [], "<html>" + "row " * 20 + "</html>"
        if val == "' and '1'='2":
            return 200, [], "<html>no rows</html>"
        if "autopwnssti" in val:
            return 200, [], "<html>id=7</html>"
        if val == "{{7*7}}":
            return 200, [], "<html>id=49</html>"
        return 200, [], "<html>q=" + val + "</html>"


    if xfh == "autopwn-evil.example":
        return 200, [], f"<html>see {xfh}</html>"
    if host == "autopwn-evil.example":
        return 302, [("Location", f"http://{host}/next")], ""
    return 200, [], "<html>home</html>"


def clean_route(path, headers, body):
    if headers.get("Content-Type", "").startswith("application/xml"):
        return 400, [], "DOCTYPE is disallowed"
    return 200, [], "<html>home</html>"


def ssti_fp_route(path, headers, body):
    # every page already contains the number 49 and nothing is evaluated
    return 200, [], "<html>Price: 49 USD, 49 items in stock</html>"


def main():
    vsrv, vurl = start(vuln_route)
    csrv, curl = start(clean_route)
    fsrv, furl = start(ssti_fp_route)
    try:
        session = wv._build_session()

        check("LDAP injection (filter logic) found",
              _has(wv.test_ldap_injection(vurl, session), "ldap injection"))
        check("clean site: no LDAP injection", wv.test_ldap_injection(curl, session) == [])

        check("XXE file disclosure found", _has(wv.test_xxe(vurl, session), "xxe"))
        check("clean site: DOCTYPE rejection reported as low-severity XXE",
              _has(wv.test_xxe(curl, session), "xxe"))

        check("CRLF injection found", _has(wv.test_crlf_injection(vurl, session), "crlf"))
        check("clean site: no CRLF injection", wv.test_crlf_injection(curl, session) == [])

        hh = wv.test_host_header_injection(vurl, session)
        check("host header reflected in body found", _has(hh, "reflected in body"))
        check("host header used in redirect found", _has(hh, "used in redirect"))
        check("password-reset link poisoning found", _has(hh, "reset link poisoning"))
        check("clean site: no host header injection", wv.test_host_header_injection(curl, session) == [])

        xp = wv.test_xpath_injection(vurl, session)
        check("XPath injection (boolean-based) found", _has(xp, "xpath injection"))
        check("clean site: no XPath injection", wv.test_xpath_injection(curl, session) == [])

        ssti = wv.test_ssti(vurl, session)
        check("SSTI still detected with the baseline-aware check",
              _has(ssti, "ssti"))
        check("SSTI: no false positive on a page that already contains 49",
              wv.test_ssti(furl, session) == [])
    finally:
        vsrv.shutdown()
        csrv.shutdown()
        fsrv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
