"""test_api_docs.py - checks that the /api/docs catalogue is built from the live routing table."""
import pathlib

from app import app as flask_app
from api_catalog import build_api_catalog

ROOT = pathlib.Path(__file__).resolve().parent
passed = 0
failed = 0


def check(name, ok):
    global passed, failed
    if ok:
        passed += 1
        print("PASS " + name)
    else:
        failed += 1
        print("FAIL " + name)


catalog = build_api_catalog(flask_app)
flat = [(item["path"], tuple(item["methods"])) for items in catalog.values() for item in items]


def has(path, method):
    return any(p == path and method in methods for p, methods in flat)


check("the catalogue lists at least 60 endpoints", len(flat) >= 60)
check("login is listed", has("/api/login", "POST"))
check("SOC alerts are listed", has("/api/soc/alerts", "GET"))
check("kill switch activation is listed", has("/api/admin/killswitch/activate", "POST"))
check("remediation is listed", has("/api/remediate", "POST"))
check("two-factor setup is listed", has("/api/admin/2fa/setup", "POST"))
check("the docs endpoint lists itself", has("/api/docs", "GET"))
check("static files are not listed", not any("static" in path for path, _ in flat))
check("no endpoint outside /api is listed", all(path.startswith("/api/") for path, _ in flat))
check("every group is not empty", all(len(items) > 0 for items in catalog.values()))
check("the expected groups exist", {"Authentication", "SOC", "Administration", "Two-factor authentication"} <= set(catalog))
source = (ROOT / "app.py").read_text(encoding="utf-8")
check("app.py serves the live catalogue", "build_api_catalog" in source)
check("the old hand-written endpoint list is gone", '"GET  /api/health": "Health check"' not in source)

print("RESULT: %d passed, %d failed" % (passed, failed))
raise SystemExit(1 if failed else 0)
