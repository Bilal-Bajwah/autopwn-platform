#!/usr/bin/env python3
"""Tests: web scanner findings reach the risk engine and the cache fingerprint (m12j)."""
import os
import shutil
import sqlite3
import sys
import tempfile

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


import cache_fingerprint
import risk_engine

SCHEMA = """
CREATE TABLE services (id INTEGER PRIMARY KEY, scan_id INTEGER, state TEXT);
CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY, scan_id INTEGER, severity TEXT);
CREATE TABLE remediation_log (id INTEGER PRIMARY KEY, scan_id INTEGER, status TEXT);
"""
WEB_TABLE = ("CREATE TABLE web_fingerprints (id INTEGER PRIMARY KEY, scan_id INTEGER, "
             "port INTEGER, plugin_name TEXT, plugin_result TEXT);")
ROW = ("INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result) VALUES (?,?,?,?)")
CRIT = ("Vulnerable web server version (CVE-2021-41773)",
        "param=Server header payload=2.4.49 severity=critical url=http://t/")

tmp = tempfile.mkdtemp()
try:
    db = os.path.join(tmp, "t.db")
    c = sqlite3.connect(db)
    c.executescript(SCHEMA + WEB_TABLE)
    c.commit()

    fp0 = cache_fingerprint.scan_fingerprint(1, db)
    check("fingerprint readable", not fp0.startswith("unreadable"))
    check("fingerprint stable", fp0 == cache_fingerprint.scan_fingerprint(1, db))

    c.execute(ROW, (1, 80) + CRIT)
    c.commit()
    fp1 = cache_fingerprint.scan_fingerprint(1, db)
    check("web finding changes fingerprint", fp1 != fp0)

    c.execute("UPDATE web_fingerprints SET plugin_result = ? WHERE scan_id = 1",
              ("param=Server header payload=2.4.49 severity=low url=http://t/",))
    c.commit()
    fp2 = cache_fingerprint.scan_fingerprint(1, db)
    check("severity change changes fingerprint", fp2 != fp1)

    c.execute(ROW, (2, 80, "Other scan", "param=- payload=- severity=high url=-"))
    c.commit()
    check("other scan does not change fingerprint", cache_fingerprint.scan_fingerprint(1, db) == fp2)

    c.execute("UPDATE web_fingerprints SET plugin_result = ? WHERE scan_id = 1", (CRIT[1],))
    c.commit()

    db2 = os.path.join(tmp, "old.db")
    c2 = sqlite3.connect(db2)
    c2.executescript(SCHEMA)
    c2.commit()
    c2.close()
    f_old = cache_fingerprint.scan_fingerprint(1, db2)
    check("db without web table still readable", not f_old.startswith("unreadable"))
    check("db without web table stable", f_old == cache_fingerprint.scan_fingerprint(1, db2))

    conn = sqlite3.connect(db)
    merged = risk_engine._merge_web_findings(conn, [], 1)
    check("web finding merged into vulns", len(merged) == 1)
    check("merged severity and cve",
          merged[:1] and merged[0]["severity"] == "critical" and merged[0]["cve_id"] == "CVE-2021-41773")
    check("scan without web rows adds nothing", risk_engine._merge_web_findings(conn, [], 99) == [])
    existing = [{"cve_id": "CVE-2021-41773", "severity": "critical", "description": "x"}]
    check("duplicate CVE not counted twice", len(risk_engine._merge_web_findings(conn, existing, 1)) == 1)
    cv, _ = risk_engine._cvss_component(merged)
    check("cvss component now above zero", cv > 0)
    check("roadmap lists the web finding",
          risk_engine._remediation_roadmap(merged)[:1] and
          risk_engine._remediation_roadmap(merged)[0]["severity"] == "critical")
    mem = sqlite3.connect(":memory:")
    check("in-memory db leaves vulns unchanged", risk_engine._merge_web_findings(mem, [], 1) == [])
    conn.close()
    mem.close()
    c.close()
finally:
    shutil.rmtree(tmp, ignore_errors=True)

src_r = open("risk_engine.py", encoding="utf-8").read()
src_g = open("report_generator.py", encoding="utf-8").read()
src_c = open("cache_fingerprint.py", encoding="utf-8").read()
check("risk engine call site once", src_r.count("vulns = _merge_web_findings(conn, vulns, scan_id)") == 1)
check("executive merge once", src_g.count("vulns = merge_vulns(vulns, _web)") == 1)
check("optional fingerprint query present", "_OPTIONAL_QUERIES" in src_c)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
