#!/usr/bin/env python3
"""Patch m12l: trend chart counts web findings; db_path_of helper; sturdier merge test."""
import os
import re
import shutil
import sys
import time
import py_compile

os.chdir(os.path.expanduser("~/autopwn-platform"))


def abort(msg):
    print("ABORT:", msg)
    print("Koi file change nahi hui.")
    sys.exit(1)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


FILES = ["web_risk.py", "chart_data.py", "test_web_risk_integration.py", "run_tests.sh"]
orig = {p: read(p) for p in FILES}
new = dict(orig)
notes = []

# 1) web_risk.db_path_of
wr = orig["web_risk.py"]
if "def db_path_of(" in wr:
    notes.append("web_risk.py: pehle se patched")
else:
    new["web_risk.py"] = wr.rstrip("\n") + '''


def db_path_of(conn):
    """File path of the main database behind an open sqlite3 connection (None for :memory:)."""
    try:
        for row in conn.execute("PRAGMA database_list").fetchall():
            if row[1] == "main" and row[2]:
                return row[2]
    except Exception:
        pass
    return None
'''
    notes.append("web_risk.py: db_path_of add hui")

# 2) chart_data.trend_points
cd = orig["chart_data.py"]
if "web_risk.db_path_of(conn)" in cd:
    notes.append("chart_data.py: pehle se patched")
else:
    old = (
        '        for sid in ids:\n'
        '            cur.execute("SELECT severity FROM vulnerabilities WHERE scan_id = ?", (sid,))\n'
        '            c = {s: 0 for s in rc.SEV_ORDER}\n'
        '            for (sev,) in cur.fetchall():\n'
        '                c[rc.normalize_severity(sev)] += 1\n'
        '            pts.append((f"#{sid}", rc.exposure_index(c)))\n'
    )
    if cd.count(old) != 1:
        abort("chart_data trend loop %d baar mila, 1 chahiye" % cd.count(old))
    repl = (
        '        import web_risk  # web scanner findings count in the trend too\n'
        '        db_path = web_risk.db_path_of(conn)\n'
        '        for sid in ids:\n'
        '            cur.execute("SELECT severity, cve_id FROM vulnerabilities WHERE scan_id = ?", (sid,))\n'
        '            rows = [{"severity": r[0], "cve_id": r[1]} for r in cur.fetchall()]\n'
        '            if db_path:\n'
        '                web = web_risk.load_web_vulns(sid, db_path)\n'
        '                for w in web:\n'
        '                    w["severity"] = str(w["severity"]).title()\n'
        '                rows = web_risk.merge_vulns(rows, web)\n'
        '            c = {s: 0 for s in rc.SEV_ORDER}\n'
        '            for v in rows:\n'
        '                c[rc.normalize_severity(v.get("severity"))] += 1\n'
        '            pts.append((f"#{sid}", rc.exposure_index(c)))\n'
    )
    new["chart_data.py"] = cd.replace(old, repl)
    notes.append("chart_data.py: trend_points mein web findings")

# 3) sturdier assertion in the m12j test
t = orig["test_web_risk_integration.py"]
old_t = 'src_g.count("load_web_vulns(scan_id)") == 1'
new_t = 'src_g.count("vulns = merge_vulns(vulns, _web)") == 1'
if new_t in t:
    notes.append("test_web_risk_integration.py: pehle se theek")
elif t.count(old_t) != 1:
    abort("test_web_risk_integration: purani assertion %d baar mili" % t.count(old_t))
else:
    new["test_web_risk_integration.py"] = t.replace(old_t, new_t)
    notes.append("test_web_risk_integration.py: executive assertion sturdy ki")

# 4) register the new suite
rt = orig["run_tests.sh"]
if "test_trend_web" in rt:
    notes.append("run_tests.sh: pehle se registered")
else:
    m = re.search(r"^(for suite in [^\n]*?)([ \t]*;[ \t]*do[ \t]*)$", rt, re.M)
    if m:
        new["run_tests.sh"] = rt[:m.end(1)] + " test_trend_web" + rt[m.start(2):]
        notes.append("run_tests.sh: test_trend_web register ho gaya")
    else:
        notes.append("run_tests.sh: suite list nahi mili, MANUAL add karna hoga")

bk = os.path.join("backups", "m12l-" + time.strftime("%Y%m%d-%H%M%S"))
os.makedirs(bk, exist_ok=True)
changed = [p for p in FILES if new[p] != orig[p]]
for p in changed:
    shutil.copy2(p, os.path.join(bk, p.replace("/", "__")))
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(new[p])
try:
    for p in changed:
        if p.endswith(".py"):
            py_compile.compile(p, doraise=True)
except py_compile.PyCompileError as exc:
    for p in changed:
        shutil.copy2(os.path.join(bk, p.replace("/", "__")), p)
    abort("compile fail, backup wapas laga diya: %s" % exc)

print("PATCH m12l OK")
for n in notes:
    print(" -", n)
print("backup:", bk)
