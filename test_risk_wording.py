"""Regression checks for the risk-engine return shape, report wording and English-only messages."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
passed = 0
failed = 0

def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: " + name)

import risk_engine as r

pending = r._exploit_component([{"status": "pending_approval"}])
check("pending path returns a (score, meta) tuple", isinstance(pending, tuple) and len(pending) == 2)
empty = r._exploit_component([])
check("empty input returns a (score, meta) tuple", isinstance(empty, tuple) and len(empty) == 2)
done = r._exploit_component([{"status": "applied", "success": 1}])
check("applied action returns a (score, meta) tuple", isinstance(done, tuple) and len(done) == 2)
check("pending score is numeric", isinstance(pending[0], (int, float)))

def read(name):
    return (ROOT / name).read_text(encoding="utf-8")

risk_src = read("risk_engine.py")
for old in ["<td>Exploit Success</td>", "Exploits attempted:", "Exploit attempts: {", "Exploit component: {"]:
    check("risk_engine.py no longer shows '%s'" % old, old not in risk_src)

rep_src = read("report_generator.py")
for old in ["Successful exploit chains", "Exploit Success Component", "Exploits: {sum("]:
    check("report_generator.py no longer shows '%s'" % old, old not in rep_src)

roman = re.compile(r"\b(nahi|khaali|nikal|karo|mein)\b")
check("input_handler.py has no Roman Urdu", not roman.search(read("input_handler.py")))
check("app.py has no Roman Urdu", not roman.search(read("app.py")))
check("app.py has no stale delete TODO", "TODO: database" not in read("app.py"))

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
