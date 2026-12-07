"""Regression suite: Module 8 Group 2 -- software supply-chain checks.

Covers the curated database (version parsing, library / server / CMS
matching, manifest validation) and the four scanner checks
(check_js_libraries, check_server_banner, check_cms_version,
check_dependency_manifests) against small local mock servers. No
internet access is used.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scanner"))

import scanner.webvuln_scan as wv
import scanner.supply_chain_db as scdb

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


def _make_handler(routes, server_header):
    """Build a request handler that serves `routes` and announces `server_header`."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def version_string(self):
            return server_header

        def do_GET(self):
            path = self.path.split("?")[0]
            status, ctype, body = routes.get(path, routes.get("*", (404, "text/plain", "not found")))
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


def _start(routes, server_header):
    """Start a mock server on a free port and return (server, base_url)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(routes, server_header))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def _types(findings):
    """Return the finding types as one lower-case string for substring checks."""
    return " | ".join(f["type"].lower() for f in findings)


VULN_HOME = (
    '<html><head><meta name="Generator" content="Drupal 7 (http://drupal.org)" />'
    '<script src="/static/jquery.min.js"></script>'
    '<script src="https://cdnjs.cloudflare.com/ajax/libs/bootstrap/3.3.7/js/bootstrap.min.js"></script>'
    '<script src="/static/lodash-4.17.21.min.js"></script>'
    '</head><body>home</body></html>'
)
PATCHED_HOME = (
    '<html><head><meta name="generator" content="WordPress 6.4.2" />'
    '<script src="/static/jquery-3.7.1.min.js"></script>'
    '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>'
    '</head><body>home</body></html>'
)


def test_database():
    """Check version parsing, matching and manifest validation."""
    check("parse_version parses a full version", scdb.parse_version("1.12.4") == (1, 12, 4))
    check("parse_version accepts a bare major version", scdb.parse_version("7") == (7, 0, 0))
    check("parse_version returns None for garbage", scdb.parse_version("abc") is None)

    check("jQuery 1.12.4 matches CVE-2020-11022",
          any(e["cve"] == "CVE-2020-11022" for e in scdb.match_library("jquery", "1.12.4")))
    check("jQuery 3.7.1 matches nothing", scdb.match_library("jquery", "3.7.1") == [])
    check("jQuery 3.5.0 is past the htmlPrefilter fix",
          not any(e["cve"] == "CVE-2020-11022" for e in scdb.match_library("jquery", "3.5.0")))
    check("Bootstrap 4.0.0 matches CVE-2019-8331",
          any(e["cve"] == "CVE-2019-8331" for e in scdb.match_library("bootstrap", "4.0.0")))
    check("Bootstrap 3.4.1 matches nothing", scdb.match_library("bootstrap", "3.4.1") == [])
    check("lodash 4.17.20 matches CVE-2021-23337",
          any(e["cve"] == "CVE-2021-23337" for e in scdb.match_library("lodash", "4.17.20")))
    check("lodash 4.17.21 matches nothing", scdb.match_library("lodash", "4.17.21") == [])
    check("Moment.js 2.29.1 matches CVE-2022-31129",
          any(e["cve"] == "CVE-2022-31129" for e in scdb.match_library("moment", "2.29.1")))
    check("AngularJS 1.5.8 is reported end of life",
          scdb.library_eol_note("angularjs", "1.5.8") is not None)

    check("script URL names the library and version",
          scdb.identify_from_url("https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js")
          == [("jquery", "1.12.4")])
    check("jquery-ui is not mistaken for jquery",
          scdb.identify_from_url("/static/jquery-ui-1.12.1.custom.min.js") == [("jquery-ui", "1.12.1")])
    check("script header yields the jQuery version",
          scdb.version_from_content("jquery", "/*! jQuery v1.8.3 | (c) jQuery Foundation */") == "1.8.3")

    apache = scdb.match_server_banner("Apache/2.4.49 (Unix)")
    cves = [e["cve"] for e in apache[0][2]] if apache else []
    check("Apache 2.4.49 matches CVE-2021-41773 and CVE-2021-42013",
          "CVE-2021-41773" in cves and "CVE-2021-42013" in cves)
    cves_250 = [e["cve"] for e in scdb.match_server_banner("Apache/2.4.50")[0][2]]
    check("Apache 2.4.50 no longer matches CVE-2021-41773",
          "CVE-2021-41773" not in cves_250 and "CVE-2021-42013" in cves_250)
    check("Apache 2.4.58 matches nothing", scdb.match_server_banner("Apache/2.4.58 (Debian)") == [])
    check("Apache 2.2.8 is reported end of life",
          scdb.match_server_banner("Apache/2.2.8 (Ubuntu) DAV/2")[0][2][-1]["cve"] == "END-OF-LIFE")
    check("nginx 1.18.0 matches CVE-2021-23017",
          scdb.match_server_banner("nginx/1.18.0 (Ubuntu)")[0][2][0]["cve"] == "CVE-2021-23017")
    check("banner without a version matches nothing", scdb.match_server_banner("Apache") == [])

    check("Drupal 7 is end of life", scdb.cms_eol_note("drupal", "7") is not None)
    check("Joomla 3.9.28 is end of life", scdb.cms_eol_note("joomla", "3.9.28") is not None)
    check("WordPress is never called end of life", scdb.cms_eol_note("wordpress", "6.4.2") is None)

    check("an HTML page is not a composer.json", scdb.validate_manifest("composer.json", "<html>") is None)
    check("package.json without dependencies is ignored",
          scdb.validate_manifest("package.json", '{"name": "x"}') is None)
    check("one pinned package is not enough for requirements.txt",
          scdb.validate_manifest("requirements.txt", "flask==2.0.1\n") is None)


def test_scanner_checks():
    """Run the four scanner checks against the mock servers."""
    vuln_routes = {
        "/": (200, "text/html", VULN_HOME),
        "/static/jquery.min.js": (200, "application/javascript",
                                  "/*! jQuery v1.8.3 | (c) jQuery Foundation */ var a=1;"),
        "/static/lodash-4.17.21.min.js": (200, "application/javascript", "/* lodash */"),
        "/composer.lock": (200, "application/json",
                           json.dumps({"packages": [{"name": "a/b"}, {"name": "c/d"}]})),
        "/package.json": (200, "application/json",
                          json.dumps({"name": "x", "dependencies": {"express": "4.17.1"}})),
        "/requirements.txt": (200, "text/plain", "flask==2.0.1\nrequests==2.25.0\n"),
    }
    patched_routes = {
        "/": (200, "text/html", PATCHED_HOME),
        "/static/jquery-3.7.1.min.js": (200, "application/javascript", "/*! jQuery v3.7.1 */"),
    }
    catch_all = {"*": (200, "text/html", "<!doctype html><html><body>app</body></html>")}
    joomla_routes = {
        "/": (200, "text/html", "<html><body>joomla site</body></html>"),
        "/administrator/manifests/files/joomla.xml": (
            200, "application/xml",
            '<?xml version="1.0"?><extension type="file"><name>files_joomla</name>'
            "<version>3.9.28</version></extension>"),
    }
    bare_routes = {"/": (200, "text/html", "<html><body>plain</body></html>")}

    servers = []
    try:
        vuln_srv, vuln_url = _start(vuln_routes, "Apache/2.4.49 (Unix)")
        patched_srv, patched_url = _start(patched_routes, "nginx/1.25.3")
        catch_srv, catch_url = _start(catch_all, "nginx/1.25.3")
        joomla_srv, joomla_url = _start(joomla_routes, "nginx/1.25.3")
        bare_srv, bare_url = _start(bare_routes, "Apache")
        servers = [vuln_srv, patched_srv, catch_srv, joomla_srv, bare_srv]
        session = wv._build_session()

        js = wv.check_js_libraries(vuln_url, session)
        check("jQuery 1.8.3 found from the script header", "jquery 1.8.3" in _types(js))
        check("Bootstrap 3.3.7 found from the CDN URL", "bootstrap 3.3.7" in _types(js))
        check("patched lodash 4.17.21 is not flagged", "lodash" not in _types(js))
        check("JavaScript finding is medium or higher",
              all(f["severity"] in ("medium", "high", "critical") for f in js))
        check("JavaScript finding lists the CVEs",
              any("CVE-2020-11022" in f["evidence"] for f in js))
        check("patched server reports no vulnerable library",
              wv.check_js_libraries(patched_url, session) == [])
        check("page without scripts reports nothing",
              wv.check_js_libraries(bare_url, session) == [])

        banner = wv.check_server_banner(vuln_url, session)
        check("Apache 2.4.49 flags CVE-2021-41773", "cve-2021-41773" in _types(banner))
        check("Apache 2.4.49 finding is critical",
              any(f["severity"] == "critical" for f in banner))
        check("banner evidence warns about backported fixes",
              all("backport" in f["evidence"] for f in banner))
        check("patched nginx 1.25.3 reports nothing",
              wv.check_server_banner(patched_url, session) == [])
        check("banner without a version reports nothing",
              wv.check_server_banner(bare_url, session) == [])

        cms = wv.check_cms_version(vuln_url, session)
        check("Drupal 7 reported as end of life",
              "end-of-life cms version (drupal 7)" in _types(cms))
        wp = wv.check_cms_version(patched_url, session)
        check("WordPress 6.4.2 is a low severity disclosure only",
              len(wp) == 1 and wp[0]["severity"] == "low"
              and "disclosure" in wp[0]["type"].lower())
        jm = wv.check_cms_version(joomla_url, session)
        check("Joomla 3.9.28 found through joomla.xml and end of life",
              "joomla 3.9.28" in _types(jm) and jm[0]["severity"] == "medium")
        check("site without a CMS reports nothing", wv.check_cms_version(bare_url, session) == [])

        manifests = wv.check_dependency_manifests(vuln_url, session)
        check("composer.lock exposure found and medium",
              any("composer.lock" in f["type"] and f["severity"] == "medium" for f in manifests))
        check("package.json exposure found",
              any("package.json" in f["type"] for f in manifests))
        check("requirements.txt exposure found",
              any("requirements.txt" in f["type"] for f in manifests))
        check("exactly the three exposed files are reported", len(manifests) == 3)
        check("manifest evidence never contains file contents",
              not any("express" in f["evidence"] for f in manifests))
        check("catch-all HTML server produces no manifest finding",
              wv.check_dependency_manifests(catch_url, session) == [])
        check("server without manifests reports nothing",
              wv.check_dependency_manifests(patched_url, session) == [])
    finally:
        for server in servers:
            server.shutdown()


def test_registration():
    """Confirm the checks are wired into the orchestrator and the maps."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "scanner", "webvuln_scan.py"), encoding="utf-8") as handle:
        src = handle.read()
    for key, fn in (("js_libraries", "check_js_libraries"),
                    ("server_banner", "check_server_banner"),
                    ("cms_version", "check_cms_version"),
                    ("dependency_manifests", "check_dependency_manifests")):
        check(f"{fn} registered in the orchestrator", f'("{key}", {fn})' in src)
    check("supply-chain findings map to CWE-1395",
          wv._map_cwe("Vulnerable JavaScript library (jQuery 1.8.3)") == "CWE-1395")
    check("supply-chain findings map to OWASP A03:2025",
          (wv._map_owasp("Exposed dependency manifest (composer.lock)") or "").startswith("A03:2025"))
    check("existing JWT mapping is unchanged", wv._map_cwe("JWT none algorithm") == "CWE-347")


def main():
    """Run every group of checks and exit non-zero on any failure."""
    test_database()
    test_scanner_checks()
    test_registration()
    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
