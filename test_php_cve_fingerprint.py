"""Regression suite: Module 8 Group 2 -- PHP CVE fingerprinting.

Checks the version-range matcher directly against vuln_database.py, and
checks check_php_version against two tiny local mock servers (one
reporting an outdated PHP version, one a patched version, one reporting
none at all). No internet access is used.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scanner"))

import scanner.webvuln_scan as wv
import scanner.vuln_database as vdb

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


def _make_handler(php_header):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"home page"
            self.send_response(200)
            if php_header:
                self.send_header("X-Powered-By", php_header)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _start_server(php_header):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(php_header))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def main():
    """Run the version-range matcher and the live scanner check together."""
    check("_parse_php_version parses a full version",
          vdb._parse_php_version("8.4.26") == (8, 4, 26))
    check("_parse_php_version defaults a missing patch digit to 0",
          vdb._parse_php_version("8.5") == (8, 5, 0))
    check("_parse_php_version returns None for garbage",
          vdb._parse_php_version("not-a-version") is None)

    old_vuln = vdb.find_matches("php", "8.4.20", "")
    check("outdated PHP 8.4.20 matches multiple 2026 CVEs",
          len(old_vuln) >= 4)
    check("outdated PHP 8.4.20 includes CVE-2026-109619",
          any(m["cve_id"] == "CVE-2026-109619" for m in old_vuln))

    patched = vdb.find_matches("php", "8.5.13", "")
    check("patched PHP 8.5.13 matches no PHP CVE",
          len(patched) == 0)

    just_below = vdb.find_matches("php", "8.5.12", "")
    check("PHP 8.5.12 (one patch below fixed) still matches",
          any(m["cve_id"] == "CVE-2026-129182" for m in just_below))

    check("old Metasploitable2 entries are unaffected (vsftpd backdoor)",
          any(m["cve_id"] == "CVE-2011-2523"
              for m in vdb.find_matches("vsftpd", "2.3.4", "")))

    vuln_server, vuln_port = _start_server("PHP/8.2.10")
    patched_server, patched_port = _start_server("PHP/8.5.13")
    none_server, none_port = _start_server(None)
    try:
        session = wv._build_session()
        vuln_findings = wv.check_php_version(f"http://127.0.0.1:{vuln_port}/", session, timeout=2)
        patched_findings = wv.check_php_version(f"http://127.0.0.1:{patched_port}/", session, timeout=2)
        none_findings = wv.check_php_version(f"http://127.0.0.1:{none_port}/", session, timeout=2)

        check("outdated PHP header is flagged by check_php_version",
              len(vuln_findings) > 0)
        check("patched PHP header is not flagged",
              len(patched_findings) == 0)
        check("missing version header reports nothing (never guesses)",
              len(none_findings) == 0)
    finally:
        vuln_server.shutdown()
        patched_server.shutdown()
        none_server.shutdown()

    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "scanner", "webvuln_scan.py"), encoding="utf-8") as handle:
        src = handle.read()
    check("check_php_version registered in the orchestrator",
          '("php_version", check_php_version)' in src)

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
