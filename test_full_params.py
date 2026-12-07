"""Unit tests for the m9h/m9k _full_params helper: confirms submit-gated
endpoints get all required fields (not just the one under test), and
that navigation/routing params already in the URL keep their real
value instead of being clobbered by a generic default."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner.webvuln_scan import _full_params

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


params = {"username", "password", "user-info-php-submit-button", "page", "do"}
result = _full_params(params, "username", "admin' OR '1'='1")
check("target param gets the payload", result["username"] == "admin' OR '1'='1")
check("submit button is present", bool(result.get("user-info-php-submit-button")))
check("password still present", "password" in result and result["password"])
check("all discovered params present in output", set(result.keys()) == params)
check("only one param holds the payload value", sum(1 for v in result.values() if v == "admin' OR '1'='1") == 1)

result2 = _full_params(params, "page", "x")
check("works when target is not username", result2["page"] == "x")
check("username gets a default, not empty", result2["username"] == "test")

# ---- m9k: base_url-aware defaults ----
base = "http://192.168.147.129/mutillidae/index.php?page=user-info.php"
r3 = _full_params(params, "username", "admin' OR '1'='1", base_url=base)
check("page keeps its real value from base_url (not generic default)", r3["page"] == "user-info.php")
check("username still gets the payload with base_url set", r3["username"] == "admin' OR '1'='1")
check("password falls back to generic default (not in query string)", r3["password"] == "test")

r4 = _full_params(params, "page", "xss-payload", base_url=base)
check("target param overrides even if it was in the query string", r4["page"] == "xss-payload")

r5 = _full_params(params, "username", "x")  # no base_url given
check("no base_url given falls back to plain default behaviour", r5["page"] == "test")

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
