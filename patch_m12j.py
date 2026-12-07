#!/usr/bin/env python3
"""Patch m12j: web scanner findings feed the risk score, cache fingerprint and executive report."""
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


FILES = ["risk_engine.py", "cache_fingerprint.py", "report_generator.py", "run_tests.sh"]
orig = {p: read(p) for p in FILES}
new = dict(orig)
notes = []

HELPER = '''def _merge_web_findings(conn, vulns, scan_id):
    """Add web scanner findings (stored in web_fingerprints) to the CVE rows.

    The web scanner never writes to the vulnerabilities table, so without this
    a target with critical web findings would still score as minimal risk. The
    same database file as the open connection is used. Any error leaves the
    CVE-only behaviour unchanged.
    """
    try:
        from web_risk import load_web_vulns, merge_vulns
        db_path = None
        for row in conn.execute("PRAGMA database_list").fetchall():
            if row[1] == "main" and row[2]:
                db_path = row[2]
        if not db_path:
            return vulns
        return merge_vulns(vulns, load_web_vulns(scan_id, db_path))
    except Exception:
        return vulns
'''

# 1) risk_engine.py
src = orig["risk_engine.py"]
if "_merge_web_findings" in src:
    notes.append("risk_engine.py: pehle se patched")
else:
    call_old = "            vulns = _db_retry(_get_vulnerabilities, conn, scan_id)\n"
    if src.count(call_old) != 1:
        abort("risk_engine: vulns = _db_retry(...) line %d baar mili, 1 chahiye" % src.count(call_old))
    src = src.replace(call_old, call_old + "            vulns = _merge_web_findings(conn, vulns, scan_id)\n")
    pat = re.compile(r"\n\n\n(# =+\n# \[16\] TEXT REPORT\n)")
    src, n = pat.subn(lambda m: "\n\n\n" + HELPER + "\n\n" + m.group(1), src)
    if n != 1:
        abort("risk_engine: '[16] TEXT REPORT' header %d baar mila, 1 chahiye" % n)
    new["risk_engine.py"] = src
    notes.append("risk_engine.py: web findings ab compute_scan_risk mein merge hoti hain")

# 2) cache_fingerprint.py
src = orig["cache_fingerprint.py"]
if "_OPTIONAL_QUERIES" in src:
    notes.append("cache_fingerprint.py: pehle se patched")
else:
    d_old = "def scan_fingerprint(scan_id, db_path=None):"
    l_old = "                    digest.update(repr(tuple(row)).encode())\n        finally:\n"
    if src.count(d_old) != 1 or src.count(l_old) != 1:
        abort("cache_fingerprint: anchors nahi mile (def=%d, loop=%d)" % (src.count(d_old), src.count(l_old)))
    optional = (
        "_OPTIONAL_QUERIES = (\n"
        '    ("web_findings", "SELECT id, plugin_name, plugin_result FROM web_fingerprints '
        'WHERE scan_id = ? ORDER BY id"),\n'
        ")\n\n\n"
    )
    loop_new = (
        "                    digest.update(repr(tuple(row)).encode())\n"
        "            for name, sql in _OPTIONAL_QUERIES:\n"
        "                digest.update(name.encode())\n"
        "                try:\n"
        "                    for row in conn.execute(sql, (scan_id,)).fetchall():\n"
        "                        digest.update(repr(tuple(row)).encode())\n"
        "                except sqlite3.OperationalError:\n"
        "                    pass\n"
        "        finally:\n"
    )
    src = src.replace(d_old, optional + d_old).replace(l_old, loop_new)
    new["cache_fingerprint.py"] = src
    notes.append("cache_fingerprint.py: web findings fingerprint mein (optional query)")

# 3) report_generator.py (executive report only)
src = orig["report_generator.py"]
if "load_web_vulns(scan_id)" in src:
    notes.append("report_generator.py: pehle se patched")
else:
    anchor = ('    _audit("exec_report_start", scan_id=scan_id)\n\n'
              '    scan, services, vulns, remediations = _fetch_scan_data(scan_id)\n')
    if src.count(anchor) != 1:
        abort("report_generator: executive fetch anchor %d baar mila, 1 chahiye" % src.count(anchor))
    block = (
        "    try:  # web scanner findings count as findings too (they live in web_fingerprints)\n"
        "        from web_risk import load_web_vulns, merge_vulns\n"
        "        _sev_keys = {str(k).lower(): k for k in SEVERITY_ORDER}\n"
        "        _web = load_web_vulns(scan_id)\n"
        "        for _w in _web:\n"
        '            _w["severity"] = _sev_keys.get(_w["severity"], _w["severity"])\n'
        "        vulns = merge_vulns(vulns, _web)\n"
        "    except Exception:\n"
        "        pass  # web findings are optional; the CVE-based numbers still work\n"
    )
    new["report_generator.py"] = src.replace(anchor, anchor + block)
    notes.append("report_generator.py: executive report mein web findings merge")

# 4) register the new suite
rt = orig["run_tests.sh"]
if "test_web_risk_integration" in rt:
    notes.append("run_tests.sh: pehle se registered")
else:
    m = re.search(r"^(for suite in [^\n]*?)([ \t]*;[ \t]*do[ \t]*)$", rt, re.M)
    if m:
        new["run_tests.sh"] = rt[:m.end(1)] + " test_web_risk_integration" + rt[m.start(2):]
        notes.append("run_tests.sh: test_web_risk_integration register ho gaya")
    else:
        notes.append("run_tests.sh: suite list nahi mili, MANUAL add karna hoga")

bk = os.path.join("backups", "m12j-" + time.strftime("%Y%m%d-%H%M%S"))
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

print("PATCH m12j OK")
for n in notes:
    print(" -", n)
print("backup:", bk)
