import base64
import hashlib
import hmac
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


def _has(findings, needle):
    return any(needle in str(f.get("type", "")).lower() for f in findings)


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


def _make_jwt(secret, payload):
    header = {"alg": "HS256", "typ": "JWT"}

    def b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    h = b64(header)
    p = b64(payload)
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return f"{h}.{p}.{sig}"


_VULN_JWT = _make_jwt("secret", {"sub": "admin", "role": "admin"})
_clean_attempts = {"n": 0}


def vuln_route(path, headers, body):
    p = path.split("?", 1)[0]
    if p == "/" or p == "":
        return 200, [("Set-Cookie", "sessionid=autopwn_fixed_sess_123; Path=/"),
                     ("Set-Cookie", f"jwt={_VULN_JWT}; Path=/")], "<html>home</html>"
    if p != "/login":
        return 404, [], "not found"
    if body:
        data = parse_qs(body)
        user = (data.get("username") or [""])[0]
        pw = (data.get("password") or [""])[0]
        if user == "admin" and pw == "admin":
            return 302, [("Location", "/dashboard"),
                         ("Set-Cookie", "sessionid=autopwn_fixed_sess_123; Path=/")], ""
        if user == "admin":
            return 401, [], "Invalid password"
        return 404, [], "User not found"
    return 200, [("Set-Cookie", "sessionid=autopwn_fixed_sess_123; Path=/"),
                 ("Set-Cookie", f"jwt={_VULN_JWT}; Path=/")], "<html>login form</html>"


def clean_route(path, headers, body):
    p = path.split("?", 1)[0]
    if p == "/" or p == "":
        return 200, [("Set-Cookie", "sessionid=autopwn_clean_sess_pre; Path=/")], "<html>home</html>"
    if p != "/login":
        return 404, [], "not found"
    if body:
        data = parse_qs(body)
        user = (data.get("username") or [""])[0]
        pw = (data.get("password") or [""])[0]
        if user == "admin" and pw == "autopwn_real_password_never_guessed":
            return 302, [("Location", "/dashboard"),
                         ("Set-Cookie", "sessionid=autopwn_clean_sess_post; Path=/")], ""
        _clean_attempts["n"] += 1
        if _clean_attempts["n"] > 3:
            return 429, [], "Too many attempts, try again later"
        return 401, [], "Invalid credentials"
    return 200, [("Set-Cookie", "sessionid=autopwn_clean_sess_pre; Path=/")], "<html>login form</html>"


def main():
    vsrv, vurl = start(vuln_route)
    csrv, curl = start(clean_route)
    try:
        session_v = wv._build_session()
        session_c = wv._build_session()

        jwt_v = wv.test_jwt_weak_secret(vurl, session_v)
        check("JWT weak signing secret found", _has(jwt_v, "jwt weak signing secret"))
        check("clean site: no JWT finding (no JWT cookie issued)",
              wv.test_jwt_weak_secret(curl, session_c) == [])

        check("default credentials accepted found",
              _has(wv.test_default_credentials(vurl, session_v), "default credentials"))
        check("clean site: no default credentials",
              wv.test_default_credentials(curl, session_c) == [])

        check("user enumeration found",
              _has(wv.test_user_enumeration(vurl, session_v), "user enumeration"))
        check("clean site: no user enumeration",
              wv.test_user_enumeration(curl, session_c) == [])

        check("missing brute-force protection found",
              _has(wv.test_missing_brute_force_protection(vurl, session_v),
                   "brute-force protection"))
        check("clean site: brute-force protection present (no finding)",
              wv.test_missing_brute_force_protection(curl, session_c) == [])

        check("session fixation found",
              _has(wv.test_session_fixation(vurl, session_v), "session fixation"))
        check("clean site: no session fixation finding",
              wv.test_session_fixation(curl, session_c) == [])
    finally:
        vsrv.shutdown()
        csrv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
