#!/usr/bin/env python3
"""
Patch m11_1j — adds a standalone RESULT-printing runner to
test_redteam_catalog.py (so run_tests.sh's `python3 "$suite.py"` pattern
works) and registers it in run_tests.sh's suite list, right after
test_redteam_foundation.
"""
import os
import re
import shutil
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
TS = datetime.now().strftime("%Y%m%d-%H%M%S")
BACKUP_DIR = os.path.join(ROOT, "backups", f"m11_1j-{TS}")
os.makedirs(BACKUP_DIR, exist_ok=True)

TEST_PATH = os.path.join(ROOT, "tests", "test_redteam_catalog.py")
RUN_TESTS_PATH = os.path.join(ROOT, "run_tests.sh")

shutil.copy2(TEST_PATH, os.path.join(BACKUP_DIR, "test_redteam_catalog.py"))
shutil.copy2(RUN_TESTS_PATH, os.path.join(BACKUP_DIR, "run_tests.sh"))
print(f"[backup] -> {BACKUP_DIR}")

# ------------------------------------------------------------- append runner
RUNNER = '''

# --------------------------------------------------------------------------
# Standalone runner so `python3 test_redteam_catalog.py` (as used by
# run_tests.sh) prints a RESULT line, matching every other suite in this
# project. Pytest can still be used directly for verbose per-test output.
# --------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    import traceback

    _module = sys.modules[__name__]
    _test_funcs = [
        (name, obj)
        for name, obj in sorted(vars(_module).items())
        if name.startswith("test_") and callable(obj)
    ]

    passed = 0
    failed = 0
    for name, func in _test_funcs:
        try:
            func()
            passed += 1
        except AssertionError as e:
            failed += 1
            print(f"FAIL: {name}: {e}")
        except Exception:
            failed += 1
            print(f"ERROR: {name}:")
            traceback.print_exc()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
'''

with open(TEST_PATH, "r", encoding="utf-8") as f:
    test_src = f.read()

if "if __name__ == \"__main__\":" not in test_src:
    with open(TEST_PATH, "a", encoding="utf-8") as f:
        f.write(RUNNER)
    print(f"[append] runner -> {TEST_PATH}")
else:
    print("[skip] runner already present")

# ------------------------------------------------------------- register in run_tests.sh
with open(RUN_TESTS_PATH, "r", encoding="utf-8") as f:
    run_src = f.read()

OLD = "test_remediation_dynamic test_redteam_foundation; do"
NEW = "test_remediation_dynamic test_redteam_foundation test_redteam_catalog; do"

assert OLD in run_src, "Expected suite-list tail not found verbatim — run_tests.sh may have changed"
run_src = run_src.replace(OLD, NEW)

with open(RUN_TESTS_PATH, "w", encoding="utf-8") as f:
    f.write(run_src)
print(f"[patch] {RUN_TESTS_PATH}")

print()
print("Done. Ab ye run karo:")
print("  python3 tests/test_redteam_catalog.py")
print("  bash run_tests.sh 2>&1 | tail -5")
