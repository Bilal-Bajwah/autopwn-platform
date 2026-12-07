"""Regression suite: Module 8 Group 3 -- mishandling of exceptional conditions.

Covers the signature database (stack traces, debug pages, file paths,
debug endpoints) and the two scanner checks (check_error_disclosure,
check_debug_endpoints) against small local mock servers. No internet
access is used.
"""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scanner"))

import scanner.webvuln_scan as wv
import scanner.exception_db as excdb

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


def _make_handler(route):
    """Build a handler that answers every request through route(method, path, query, body)."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self, method):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            path, _, query = self.path.partition("?")
            status, ctype, text = route(method, path, query, body, self.headers)
            data = text.encode("latin-1", "replace")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._serve("GET")

        def do_POST(self):
            self._serve("POST")

    return Handler


def _start(route):
    """Start a mock server on a free port and return (server, base_url)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(route))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def _types(findings):
    """Return the finding types as one lower-case string for substring checks."""
    return " | ".join(f["type"].lower() for f in findings)


PHPINFO = ("<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.1.2</h1>"
           "<p>This program makes use of the Zend Scripting Language Engine</p></body></html>")
PHP_WARNING = ("<br /><b>Warning</b>:  mysql_connect(): Access denied for user 'x' in "
               "<b>/var/www/html/db.php</b> on line <b>12</b><br />")
DJANGO_404 = ("<h1>Page not found (404)</h1><p>Using the URLconf defined in app.urls, "
              "Django tried these URL patterns.</p><p>You're seeing this error because "
              "you have <code>DEBUG = True</code> in your Django settings file.</p>")
PY_TRACE = ('Traceback (most recent call last):\n  File "/srv/app/views.py", line 10, '
            'in index\n    json.loads(body)\njson.decoder.JSONDecodeError')


def vulnerable_route(method, path, query, body, headers):
    """A badly configured site: debug pages, stack traces and exposed endpoints."""
    if path.startswith("/autopwn-m8d-probe"):
        return 404, "text/html", DJANGO_404
    if method == "POST" and "json" in (headers.get("Content-Type") or ""):
        return 500, "text/plain", PY_TRACE
    if method == "POST":
        return 500, "text/plain", "Internal Server Error"
    if "%00" in query or "\x00" in query:
        return 500, "text/html", PHP_WARNING
    if path == "/phpinfo.php":
        return 200, "text/html", PHPINFO
    if path == "/console":
        return 200, "text/html", "<title>Console // Werkzeug Debugger</title>"
    if path == "/actuator/env":
        return 200, "application/json", '{"activeProfiles": [], "propertySources": []}'
    if path == "/actuator/heapdump":
        return 200, "application/octet-stream", "JAVA PROFILE 1.0.2\x00" + "x" * 200
    if path == "/server-status":
        return 200, "text/html", "<h1>Apache Server Status for localhost</h1>"
    if path == "/":
        return 200, "text/html", "<html>home</html>"
    return 404, "text/plain", "not found"


def clean_route(method, path, query, body, headers):
    """A well-behaved site: controlled errors, nothing exposed."""
    if method == "POST":
        return 400, "text/plain", "Bad Request"
    if path == "/":
        return 200, "text/html", "<html>home</html>"
    return 404, "text/plain", "Not Found"


def crashy_route(method, path, query, body, headers):
    """A site that crashes on POST but leaks nothing."""
    if method == "POST":
        return 500, "text/plain", "Internal Server Error"
    return clean_route(method, path, query, body, headers)


def always_500_route(method, path, query, body, headers):
    """A site whose landing page itself already answers 500."""
    return 500, "text/plain", "Internal Server Error"


def catch_all_route(method, path, query, body, headers):
    """A single-page app answering 200 HTML for every path."""
    return 200, "text/html", "<!doctype html><html><body>app</body></html>"


def test_database():
    """Check the signature database directly."""
    def keys(status, text):
        return [h["key"] for h in excdb.analyze_response(status, text)]

    check("Python traceback recognised", "python" in keys(500, PY_TRACE))
    check("Java stack frame recognised",
          "java" in keys(500, "Exception\n\tat com.app.Foo.bar(Foo.java:42)"))
    check("Node.js stack frame recognised",
          "node" in keys(500, "Error: x\n    at Object.<anonymous> (/srv/app/index.js:10:5)"))
    check("Go panic recognised", "go" in keys(500, "goroutine 1 [running]:\nmain.main()"))
    check("PHP warning with file path recognised (tags stripped)", "php" in keys(500, PHP_WARNING))
    check("Django debug page recognised as debug mode",
          any(h["kind"] == "debug" for h in excdb.analyze_response(404, DJANGO_404)))
    check("Werkzeug debugger recognised",
          "werkzeug" in keys(500, "<title>Werkzeug Debugger</title>"))
    check("SQL syntax error recognised",
          "sql" in keys(500, "You have an error in your SQL syntax near 'x'"))
    check("file path alone is reported on an error page",
          keys(404, "not found in /var/www/html/x") == ["path"])
    check("file path alone is ignored on a normal 200 page",
          keys(200, "see /var/www/html/x") == [])
    check("ordinary page produces no hit", keys(200, "<html>welcome</html>") == [])
    check("a plain 'Internal Server Error' page produces no hit",
          keys(500, "Internal Server Error") == [])
    check("the excerpt is short", all(len(h["excerpt"]) <= 120
                                      for h in excdb.analyze_response(500, PHP_WARNING)))
    check("phpinfo signature needs both patterns",
          not excdb.debug_endpoint_matches(excdb.DEBUG_ENDPOINTS[13], "PHP Version only"))


def test_scanner_checks():
    """Run both scanner checks against the mock servers."""
    servers = []
    try:
        vuln_srv, vuln_url = _start(vulnerable_route)
        clean_srv, clean_url = _start(clean_route)
        crashy_srv, crashy_url = _start(crashy_route)
        broken_srv, broken_url = _start(always_500_route)
        spa_srv, spa_url = _start(catch_all_route)
        servers = [vuln_srv, clean_srv, crashy_srv, broken_srv, spa_srv]
        session = wv._build_session()

        err = wv.check_error_disclosure(vuln_url, session)
        check("Django debug mode found from the unknown-path probe",
              "framework debug mode enabled (django debug page)" in _types(err))
        check("Python traceback found from the malformed JSON probe",
              "verbose error disclosure (python traceback)" in _types(err))
        check("PHP error found from the null-byte probe",
              "verbose error disclosure (php error with file path)" in _types(err))
        check("caller session keeps its own retry adapter",
              session.get_adapter(vuln_url).max_retries.total not in (0, False))
        dbg = wv.check_debug_mode(vuln_url, session)
        check("check_debug_mode survives a 5xx answer without raising",
              isinstance(dbg, list))
        check("unhandled exception reported for malformed input",
              "unhandled exception on malformed input" in _types(err))
        check("debug mode finding is high severity",
              any(f["severity"] == "high" and "debug mode" in f["type"].lower() for f in err))
        check("each error type is reported once",
              len(_types(err).split(" | ")) == len(set(_types(err).split(" | "))))
        check("evidence names the probe that triggered it",
              any("probe" in f["evidence"] for f in err))
        check("clean server produces no error finding",
              wv.check_error_disclosure(clean_url, session) == [])
        crashy = wv.check_error_disclosure(crashy_url, session)
        check("crash without a leak is a single low unhandled-exception finding",
              len(crashy) == 1 and crashy[0]["severity"] == "low"
              and "unhandled" in crashy[0]["type"].lower())
        check("a landing page that is already 5xx is not blamed on the probes",
              wv.check_error_disclosure(broken_url, session) == [])
        check("catch-all HTML server produces no error finding",
              wv.check_error_disclosure(spa_url, session) == [])

        dbg = wv.check_debug_endpoints(vuln_url, session)
        check("phpinfo() exposure found", "phpinfo()" in _types(dbg))
        check("Werkzeug console exposure found", "werkzeug console" in _types(dbg))
        check("Spring Boot /actuator/env exposure found", "/actuator/env" in _types(dbg))
        check("heap dump found from its first bytes and critical",
              any("heapdump" in f["type"] and f["severity"] == "critical" for f in dbg))
        check("Apache mod_status exposure found", "mod_status" in _types(dbg))
        check("exactly the five exposed endpoints are reported", len(dbg) == 5)
        check("clean server exposes no debug endpoint",
              wv.check_debug_endpoints(clean_url, session) == [])
        check("catch-all HTML server exposes no debug endpoint",
              wv.check_debug_endpoints(spa_url, session) == [])
    finally:
        for server in servers:
            server.shutdown()


def test_registration():
    """Confirm the checks are wired into the orchestrator and the maps."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "scanner", "webvuln_scan.py"), encoding="utf-8") as handle:
        src = handle.read()
    for key, fn in (("error_disclosure", "check_error_disclosure"),
                    ("debug_endpoints", "check_debug_endpoints")):
        check(f"{fn} registered in the orchestrator", f'("{key}", {fn})' in src)
    check("verbose errors map to CWE-209",
          wv._map_cwe("Verbose error disclosure (Python traceback)") == "CWE-209")
    check("debug mode maps to CWE-489",
          wv._map_cwe("Framework debug mode enabled (Django debug page)") == "CWE-489")
    check("debug interfaces map to CWE-489",
          wv._map_cwe("Debug interface exposed (phpinfo())") == "CWE-489")
    check("unhandled exceptions map to CWE-248",
          wv._map_cwe("Unhandled exception on malformed input") == "CWE-248")
    check("error handling maps to OWASP A10:2025",
          (wv._map_owasp("Verbose error disclosure (Java stack trace)") or "").startswith("A10:2025"))
    check("debug interfaces map to OWASP A02:2025",
          (wv._map_owasp("Debug interface exposed (Apache mod_status)") or "").startswith("A02:2025"))
    check("earlier supply-chain mapping is unchanged",
          (wv._map_owasp("Exposed dependency manifest (composer.lock)") or "").startswith("A03:2025"))
    check("existing SQL injection mapping is unchanged",
          wv._map_cwe("SQL Injection") == "CWE-89")


def main():
    """Run every group of checks and exit non-zero on any failure."""
    test_database()
    test_scanner_checks()
    test_registration()
    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
