"""test_legacy_api_key.py - guards against the legacy shared API key coming back into app.py."""
import ast
import pathlib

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


source = (ROOT / "app.py").read_text(encoding="utf-8")
try:
    ast.parse(source)
    parsed = True
except SyntaxError:
    parsed = False

check("app.py parses", parsed)
check("app.py has no default API key literal", "change-me-in-production" not in source)
check("app.py has no unused require_api_key decorator", "require_api_key" not in source)
check("app.py has no module-level API_KEY", "API_KEY" not in source)

print("RESULT: %d passed, %d failed" % (passed, failed))
raise SystemExit(1 if failed else 0)
