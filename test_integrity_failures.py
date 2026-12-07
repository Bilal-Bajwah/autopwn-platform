"""Tests for Software or Data Integrity Failures checks (Module 8, Group 7)."""
import base64
import os
import pickle
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote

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


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


_JAVA = base64.b64encode(b"\xac\xed\x00\x05sr\x00\x04User").decode()
_PICKLE = base64.b64encode(pickle.dumps({"role": "admin"}, protocol=4)).decode()
_PHP = 'O:4:"User":1:{s:4:"role";s:5:"admin";}'
_PRIV_COOKIE = _b64u(b'{"user":"bob","role":"admin","exp":1893456000}')
_SIGNED_COOKIE = _b64u(b'{"user":"bob","role":"user","sig":"deadbeef"}')
_THEME_COOKIE = _b64u(b'{"theme":"dark","lang":"en"}')
_JWT_COOKIE = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.c2lnbmF0dXJl"

HOME_VULN = f"""<html><head>
<script src="https://cdn.example.test/lib.js"></script>
<link rel="stylesheet" href="https://cdn.example.test/site.css">
<script src="/static/app.js"></script>
<script src="https://cdn.other.test/ok.js" integrity="sha384-abc" crossorigin="anonymous"></script>
</head><body><form>
<input type="hidden" name="state" value="{_PICKLE}">
<input type="hidden" name="csrf" value="a1b2c3d4e5f6">
</form></body></html>"""

HOME_CLEAN = """<html><head>
<script src="/static/app.js"></script>
<script src="https://cdn.example.test/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>
<link rel="stylesheet" href="https://cdn.example.test/site.css" integrity="sha384-def">
</head><body><form><input type="hidden" name="csrf" value="a1b2c3d4e5f6"></form></body></html>"""


def start(route):
    class H(BaseHTTPRequestHandler):
        def _do(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode() if length else ""
            status, headers, text = route(self.path, dict(self.headers), body)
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


def vuln_route(path, headers, body):
    p = path.split("?", 1)[0]
    if p == "/":
        return 200, [("Content-Type", "text/html"),
                     ("Set-Cookie", f"sess_obj={_JAVA}; Path=/"),
                     ("Set-Cookie", f"auth_data={_PRIV_COOKIE}; Path=/")], HOME_VULN
    if p == "/.gitlab-ci.yml":
        return 200, [("Content-Type", "text/plain")], \
            "stages:\n  - build\nbuild:\n  script:\n    - make all\n"
    return 404, [], "not found"


def clean_route(path, headers, body):
    p = path.split("?", 1)[0]
    if p == "/":
        return 200, [("Content-Type", "text/html"),
                     ("Set-Cookie", "sessionid=a8f3c2e1d4b5978a; Path=/"),
                     ("Set-Cookie", f"signed_prefs={_SIGNED_COOKIE}; Path=/"),
                     ("Set-Cookie", f"theme_data={_THEME_COOKIE}; Path=/"),
                     ("Set-Cookie", f"jwt={_JWT_COOKIE}; Path=/")], HOME_CLEAN
    return 200, [("Content-Type", "text/html")], "<html>catch-all page</html>"


def main():
    # ---- helper unit tests ----
    check("java signature", wv._serialized_signature(_JAVA) == "Java serialized object")
    check("php signature (raw)", wv._serialized_signature(_PHP) == "PHP serialized object")
    check("php signature (url-encoded)",
          wv._serialized_signature(quote(_PHP)) == "PHP serialized object")
    check("pickle signature", wv._serialized_signature(_PICKLE) == "Python pickle")
    check("plain token is not serialized",
          wv._serialized_signature("hello-world-token-abc") is None)
    check("JWT is not a serialized object", wv._serialized_signature(_JWT_COOKIE) is None)
    check("privilege keys found in unsigned cookie",
          wv._client_side_privilege_keys(_PRIV_COOKIE) == ["role"])
    check("signed cookie is ignored", wv._client_side_privilege_keys(_SIGNED_COOKIE) == [])
    check("non-privilege JSON cookie is ignored",
          wv._client_side_privilege_keys(_THEME_COOKIE) == [])
    check("JWT cookie is ignored", wv._client_side_privilege_keys(_JWT_COOKIE) == [])

    # ---- mock servers ----
    vsrv, vurl = start(vuln_route)
    csrv, curl = start(clean_route)
    try:
        sv = wv._build_session()
        sc = wv._build_session()

        r = wv.check_subresource_integrity(vurl, sv)
        check("SRI: external script found", _count(r, "external script") == 1)
        check("SRI: external stylesheet found", _count(r, "external stylesheet") == 1)
        check("SRI: only the 2 unprotected resources reported",
              _count(r, "subresource integrity") == 2)
        check("clean site: no SRI finding", wv.check_subresource_integrity(curl, sc) == [])

        r = wv.check_insecure_deserialization(vurl, sv)
        check("deserialization: cookie found", _count(r, "serialized object in cookie") == 1)
        check("deserialization: hidden field found",
              _count(r, "serialized object in form field") == 1)
        check("deserialization: exactly 2 findings", len(r) == 2)
        check("clean site: no deserialization finding",
              wv.check_insecure_deserialization(curl, sc) == [])

        r = wv.check_client_side_trust(vurl, sv)
        check("client-side trust: unsigned role cookie found",
              _count(r, "unsigned client-side privilege") == 1)
        check("client-side trust: exactly 1 finding", len(r) == 1)
        check("clean site: no client-side trust finding",
              wv.check_client_side_trust(curl, sc) == [])

        r = wv.check_cicd_exposure(vurl, sv)
        check("CI/CD: exposed pipeline found", _count(r, "ci/cd pipeline") == 1)
        check("CI/CD: path is .gitlab-ci.yml", any(".gitlab-ci.yml" in str(v) for f in r for v in f.values()))
        check("CI/CD: exactly 1 finding", len(r) == 1)
        check("clean site (200 catch-all): no CI/CD finding",
              wv.check_cicd_exposure(curl, sc) == [])
    finally:
        vsrv.shutdown()
        csrv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
