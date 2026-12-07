"""Tests for Module 8 Group 4: cryptographic failure checks."""
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


import warnings  # noqa: E402

import urllib3  # noqa: E402

urllib3.disable_warnings()


class _QuietServer(ThreadingHTTPServer):
    """Mock server that stays silent when a probe aborts a handshake."""

    def handle_error(self, request, client_address):
        pass


def _client_handshake(url, version):
    """True when a raw client can complete a handshake at exactly this TLS version."""
    import socket
    port = int(url.rsplit(":", 1)[1].strip("/"))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname="127.0.0.1"):
                    return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def make_handler(routes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self):
            path = self.path.split("?")[0]
            status, headers, body = routes(path)
            data = body.encode()
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _serve
        do_POST = _serve

    return Handler


def start_http(routes):
    server = _QuietServer(("127.0.0.1", 0), make_handler(routes))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def start_https(routes, crt, key, legacy=False):
    server = _QuietServer(("127.0.0.1", 0), make_handler(routes))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    if legacy:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"https://127.0.0.1:{server.server_address[1]}/"


counter = [1000]


def vuln_http(path):
    if path == "/server.key":
        return 200, [("Content-Type", "text/plain")], (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n")
    if path == "/":
        counter[0] += 1
        return 200, [
            ("Content-Type", "text/html"),
            ("Set-Cookie", f"sessionid={counter[0]}; Path=/"),
            ("Set-Cookie", "theme=dark; Path=/"),
            ("WWW-Authenticate", 'Basic realm="x"'),
        ], ('<form action="/login"><input type="password" name="p"></form>'
            ' {"password": "5f4dcc3b5aa765d61d8327deb882cf99"}')
    return 404, [], "not found"


def clean_http(path):
    if path == "/":
        return 200, [
            ("Content-Type", "text/html"),
            ("Set-Cookie", f"sessionid={secrets.token_hex(16)}; Path=/; HttpOnly; SameSite=Lax"),
        ], "<html>home</html>"
    return 404, [], "not found"


def vuln_https(path):
    if path == "/":
        return 200, [
            ("Content-Type", "text/html"),
            ("Set-Cookie", f"sessionid={secrets.token_hex(16)}; Path=/"),
        ], ('<script src="http://cdn.example/x.js"></script>'
            '<img src="http://cdn.example/a.png">')
    return 404, [], "not found"


def clean_https(path):
    if path == "/":
        return 200, [
            ("Content-Type", "text/html"),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Set-Cookie", f"sessionid={secrets.token_hex(16)}; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ], "<html>ok</html>"
    return 404, [], "not found"


def make_cert(tmp):
    key = os.path.join(tmp, "k.pem")
    crt = os.path.join(tmp, "c.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
         "-out", crt, "-days", "30", "-subj", "/CN=autopwn-test"],
        check=True, capture_output=True)
    return crt, key


def main():
    names = ["check_tls_certificate", "check_tls_protocols", "check_hsts",
             "check_cookie_security_flags", "check_insecure_transport_content",
             "check_weak_session_tokens", "check_crypto_material_exposure"]
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "scanner", "webvuln_scan.py"), encoding="utf-8").read()
    for name in names:
        check(f"{name} is defined and registered", src.count(name) >= 2)

    expired = wv._tls_verify_findings(10, "certificate has expired", "h", 443)
    mismatch = wv._tls_verify_findings(62, "Hostname mismatch", "h", 443)
    selfsig = wv._tls_verify_findings(18, "self-signed certificate", "h", 443)
    other = wv._tls_verify_findings(999, "odd failure", "h", 443)
    check("verify code 10 maps to expired certificate", _has(expired, "expired"))
    check("verify code 62 maps to hostname mismatch", _has(mismatch, "hostname mismatch"))
    check("verify code 18 maps to self-signed certificate", _has(selfsig, "self-signed"))
    check("unknown verify code still produces a finding", len(other) == 1)

    old_verify = wv.CFG.get("verify_ssl")
    wv.CFG["verify_ssl"] = False
    servers = []
    try:
        session = wv._build_session()

        vsrv, vurl = start_http(vuln_http)
        csrv, curl = start_http(clean_http)
        servers += [vsrv, csrv]

        check("password form over HTTP found",
              _has(wv.check_insecure_transport_content(vurl, session), "password form served over http"))
        check("Basic auth over HTTP found",
              _has(wv.check_insecure_transport_content(vurl, session), "basic authentication"))
        check("session cookie without HttpOnly found",
              _has(wv.check_cookie_security_flags(vurl, session), "cookie without httponly"))
        check("sequential numeric session id found",
              _has(wv.check_weak_session_tokens(vurl, session), "predictable session identifier"))
        check("exposed private key found",
              _has(wv.check_crypto_material_exposure(vurl, session), "private key exposed"))
        check("MD5-length password hash found",
              _has(wv.check_crypto_material_exposure(vurl, session), "weak password hash"))

        check("clean site: no password form",
              not _has(wv.check_insecure_transport_content(curl, session), "password form"))
        check("clean site: cookie flags fine", wv.check_cookie_security_flags(curl, session) == [])
        check("clean site: random session ids fine", wv.check_weak_session_tokens(curl, session) == [])
        check("clean site: no crypto material", wv.check_crypto_material_exposure(curl, session) == [])

        check("http target: certificate check skipped", wv.check_tls_certificate(curl, session) == [])
        check("http target: HSTS check skipped", wv.check_hsts(curl, session) == [])
        check("http target: protocol check skipped", wv.check_tls_protocols(curl, session) == [])

        tls_ok = True
        try:
            tmp = tempfile.mkdtemp()
            crt, key = make_cert(tmp)
        except (OSError, subprocess.CalledProcessError):
            tls_ok = False
            print("  [SKIP] openssl not available, TLS server tests skipped")

        if tls_ok:
            hsrv, hurl = start_https(vuln_https, crt, key)
            gsrv, gurl = start_https(clean_https, crt, key)
            servers += [hsrv, gsrv]

            check("self-signed certificate found",
                  _has(wv.check_tls_certificate(hurl, session), "self-signed"))
            protos = wv.check_tls_protocols(hurl, session)
            check("modern server: no deprecated TLS protocol", not _has(protos, "deprecated tls protocol"))
            check("modern server: no weak cipher accepted", not _has(protos, "weak tls cipher"))
            check("missing HSTS found", _has(wv.check_hsts(hurl, session), "missing hsts"))
            check("strong HSTS accepted", wv.check_hsts(gurl, session) == [])
            cookies = wv.check_cookie_security_flags(hurl, session)
            check("cookie without Secure flag found on HTTPS", _has(cookies, "cookie without secure"))
            check("cookie without HttpOnly found on HTTPS", _has(cookies, "cookie without httponly"))
            check("clean HTTPS cookies fine", wv.check_cookie_security_flags(gurl, session) == [])
            mixed = wv.check_insecure_transport_content(hurl, session)
            check("mixed active content found", _has(mixed, "mixed content: active"))
            check("mixed passive content found", _has(mixed, "passive"))
            check("clean HTTPS page has no mixed content",
                  not _has(wv.check_insecure_transport_content(gurl, session), "mixed content"))

            legacy_ok = False
            try:
                lsrv, lurl = start_https(vuln_https, crt, key, legacy=True)
                servers.append(lsrv)
                legacy_ok = _client_handshake(lurl, ssl.TLSVersion.TLSv1)
            except (ssl.SSLError, ValueError, OSError):
                legacy_ok = False
            if legacy_ok:
                check("legacy server: deprecated TLS protocol found",
                      _has(wv.check_tls_protocols(lurl, session), "deprecated tls protocol"))
            else:
                print("  [SKIP] this OpenSSL build cannot serve TLS 1.0, legacy test skipped")
    finally:
        wv.CFG["verify_ssl"] = old_verify
        for srv in servers:
            srv.shutdown()

    dsrv, durl = start_http(vuln_http)
    try:
        legacy = wv.check_security_headers(durl, wv._build_session())
        names = _types(legacy)
        check("old header check survives a site that sets cookies", isinstance(legacy, list))
        check("old header check still reports missing CSP",
              "missing security header: content-security-policy" in names)
        check("old header check no longer reports HSTS on HTTP",
              not any("strict-transport-security" in n for n in names))
        check("old header check no longer duplicates cookie flags",
              not any(n.startswith("cookie missing") for n in names))
    except Exception as exc:
        check(f"old header check raised {type(exc).__name__}", False)
    finally:
        dsrv.shutdown()

    boom_srv, boom_url = start_http(
        lambda path: (500, [("Content-Type", "text/plain")], "boom"))
    try:
        try:
            got = wv._build_session().get(boom_url, timeout=15)
            check("shared session returns a 5xx answer instead of raising",
                  got.status_code == 500 and got.text == "boom")
        except Exception:
            check("shared session returns a 5xx answer instead of raising", False)
    finally:
        boom_srv.shutdown()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
