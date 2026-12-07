"""Unit tests for scanner/discovery.py same-host page discovery."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner.discovery import discover_urls, KNOWN_SUBAPPS
from scanner.webvuln_scan import PAGE_LEVEL_NAMES
import scanner.webvuln_scan as wv

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


class FakeResp:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text


class FakeSession:
    def __init__(self, routes):
        self.routes = routes

    def get(self, url, timeout=None, allow_redirects=True):
        # exact match first, then the longest matching prefix -- prevents the
        # root URL (which is a string-prefix of every sub-path) from
        # shadowing more specific routes.
        if url in self.routes:
            return self.routes[url]
        best = None
        for prefix in self.routes:
            if url.startswith(prefix):
                if best is None or len(prefix) > len(best):
                    best = prefix
        if best is not None:
            return self.routes[best]
        return FakeResp(404, "")


class ThrowSession:
    def get(self, *a, **kw):
        raise ConnectionError("boom")


BASE = "http://192.168.147.129/"

check("no session returns base only", discover_urls(BASE, None) == [BASE])

routes = {BASE: FakeResp(200, '<a href="/mutillidae/">m</a> <a href="/dvwa/">d</a>')}
for sub in KNOWN_SUBAPPS:
    routes[BASE + sub] = FakeResp(200, "ok")
urls = discover_urls(BASE, FakeSession(routes), timeout=5, max_pages=20)
check("base included", BASE in urls)
for sub in KNOWN_SUBAPPS:
    check(f"subapp included: {sub}", (BASE + sub) in urls)

routes2 = {BASE: FakeResp(200, "")}
for sub in KNOWN_SUBAPPS:
    routes2[BASE + sub] = FakeResp(404, "")
urls2 = discover_urls(BASE, FakeSession(routes2), timeout=5, max_pages=20)
check("unreachable subapps excluded", urls2 == [BASE])

routes3 = {BASE: FakeResp(200, '<a href="/extra-page">x</a>'),
           BASE + "extra-page": FakeResp(200, "ok")}
for sub in KNOWN_SUBAPPS:
    routes3[BASE + sub] = FakeResp(404, "")
urls3 = discover_urls(BASE, FakeSession(routes3), timeout=5, max_pages=20)
check("root page link followed", (BASE + "extra-page") in urls3)

routes4 = {BASE: FakeResp(200, '<a href="http://evil.example.com/x">x</a>')}
for sub in KNOWN_SUBAPPS:
    routes4[BASE + sub] = FakeResp(404, "")
urls4 = discover_urls(BASE, FakeSession(routes4), timeout=5, max_pages=20)
check("off-host link excluded", all("evil.example.com" not in u for u in urls4))

routes5 = {BASE: FakeResp(200, '<a href="/style.css">c</a> <a href="/app.js">j</a>')}
for sub in KNOWN_SUBAPPS:
    routes5[BASE + sub] = FakeResp(404, "")
urls5 = discover_urls(BASE, FakeSession(routes5), timeout=5, max_pages=20)
check("css/js links skipped", urls5 == [BASE])

routes6 = {BASE: FakeResp(200, "")}
for sub in KNOWN_SUBAPPS:
    routes6[BASE + sub] = FakeResp(200, "ok")
urls6 = discover_urls(BASE, FakeSession(routes6), timeout=5, max_pages=2)
check("max_pages cap respected", len(urls6) <= 2)

urls7 = discover_urls(BASE, ThrowSession(), timeout=5, max_pages=5)
check("network error degrades to base only", urls7 == [BASE])

# consistency: every PAGE_LEVEL_NAMES entry must be a real test_fns name
src = open("scanner/webvuln_scan.py").read()
for name in PAGE_LEVEL_NAMES:
    check(f"PAGE_LEVEL_NAMES has matching test_fns entry: {name}",
          f'("{name}",' in src)

check("CFG has crawl_discovery default True", wv.CFG.get("crawl_discovery") is True)
check("CFG has crawl_max_pages default", wv.CFG.get("crawl_max_pages") == 16)

# ---- m9f: depth-2 BFS additions ----
routes_d2 = {
    BASE: FakeResp(200, '<a href="/mutillidae/">m</a>'),
    BASE + "mutillidae/": FakeResp(200, '<a href="/mutillidae/index.php?page=user-info.php">u</a>'),
    BASE + "mutillidae/index.php?page=user-info.php": FakeResp(200, "vulnerable page"),
}
for sub in KNOWN_SUBAPPS:
    routes_d2.setdefault(BASE + sub, FakeResp(404, ""))
urls_d2 = discover_urls(BASE, FakeSession(routes_d2), timeout=5, max_pages=20, max_depth=2)
check("depth-2 reaches link-of-a-link page",
      (BASE + "mutillidae/index.php?page=user-info.php") in urls_d2)

urls_d1 = discover_urls(BASE, FakeSession(routes_d2), timeout=5, max_pages=20, max_depth=1)
check("depth-1 does NOT reach link-of-a-link page",
      (BASE + "mutillidae/index.php?page=user-info.php") not in urls_d1)

urls_d2_cap = discover_urls(BASE, FakeSession(routes_d2), timeout=5, max_pages=2, max_depth=2)
check("max_pages cap still respected at depth 2", len(urls_d2_cap) <= 2)

# ---- m9m: form action= discovery ----
routes_form = {
    BASE + "mutillidae/": FakeResp(
        200, '<form action="./index.php?page=user-info.php">x</form>'),
}
for sub in KNOWN_SUBAPPS:
    routes_form.setdefault(BASE + sub, FakeResp(404, ""))
routes_form[BASE] = FakeResp(200, "")
urls_form = discover_urls(BASE, FakeSession(routes_form), timeout=5, max_pages=20, max_depth=2)
check("form action target discovered",
      any("user-info.php" in u for u in urls_form))

routes_form_abs = {
    BASE + "mutillidae/": FakeResp(
        200, '<form action="http://evil.example.com/steal">x</form>'),
}
for sub in KNOWN_SUBAPPS:
    routes_form_abs.setdefault(BASE + sub, FakeResp(404, ""))
routes_form_abs[BASE] = FakeResp(200, "")
urls_form_abs = discover_urls(BASE, FakeSession(routes_form_abs), timeout=5, max_pages=20, max_depth=2)
check("off-host form action excluded", all("evil.example.com" not in u for u in urls_form_abs))

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
