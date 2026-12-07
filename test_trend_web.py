#!/usr/bin/env python3
"""Trend chart counts web scanner findings, from the same database as the connection (m12l)."""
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


import chart_data
import report_charts as rc
import report_generator as rg
import web_risk

# db_path_of
mem = sqlite3.connect(":memory:")
check("in-memory db has no path", web_risk.db_path_of(mem) is None)
mem.close()

tmp = tempfile.mkdtemp()
real_conn, real_loader = rg._get_connection, web_risk.load_web_vulns
try:
    db = os.path.join(tmp, "t.db")
    c = sqlite3.connect(db)
    c.executescript("""
        CREATE TABLE scans (id INTEGER PRIMARY KEY, target_ip TEXT, status TEXT);
        CREATE TABLE services (id INTEGER PRIMARY KEY, scan_id INTEGER, service_name TEXT);
        CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY, scan_id INTEGER, severity TEXT, cve_id TEXT);
        INSERT INTO scans VALUES (1, '10.0.0.5', 'completed'), (2, '10.0.0.5', 'completed');
        INSERT INTO services VALUES (1, 1, 'http'), (2, 2, 'http');
        INSERT INTO vulnerabilities VALUES (1, 2, 'Medium', 'CVE-2020-0001');
    """)
    c.commit()
    c.close()
    check("path of file db", web_risk.db_path_of(sqlite3.connect(db)) == os.path.realpath(db)
          or web_risk.db_path_of(sqlite3.connect(db)) == db)

    def zero():
        counts = {s: 0 for s in rc.SEV_ORDER}
        return rc.exposure_index(counts)

    def expected(*sevs):
        counts = {s: 0 for s in rc.SEV_ORDER}
        for sev in sevs:
            counts[rc.normalize_severity(sev)] += 1
        return rc.exposure_index(counts)

    seen = []

    def fake_loader(sid, db_path=None):
        seen.append((sid, db_path))
        if sid == 1:
            return [{"severity": "critical", "cve_id": "", "type": "Apache bug", "port": 80},
                    {"severity": "low", "cve_id": "", "type": "Missing header", "port": 80}]
        return []

    rg._get_connection = lambda: sqlite3.connect(db)
    web_risk.load_web_vulns = fake_loader
    pts = dict(chart_data.trend_points(2))
    check("two trend points", set(pts) == {"#1", "#2"})
    check("scan 1 counts its web findings", pts.get("#1") == expected("Critical", "Low"))
    check("scan 1 no longer looks clean", pts.get("#1", 0) > zero())
    check("scan 2 keeps its CVE row", pts.get("#2") == expected("Medium"))
    check("loader got the connection's own db",
          seen and all(p and os.path.realpath(p) == os.path.realpath(db) for _, p in seen))

    web_risk.load_web_vulns = lambda sid, db_path=None: [
        {"severity": "medium", "cve_id": "CVE-2020-0001", "type": "dup", "port": 80}]
    pts = dict(chart_data.trend_points(2))
    check("duplicate CVE not counted twice", pts.get("#2") == expected("Medium"))

    def boom(sid, db_path=None):
        raise RuntimeError("down")

    web_risk.load_web_vulns = boom
    try:
        chart_data.trend_points(2)
        check("loader failure does not break the trend", True)
    except Exception:
        check("loader failure does not break the trend", False)
finally:
    rg._get_connection, web_risk.load_web_vulns = real_conn, real_loader
    shutil.rmtree(tmp, ignore_errors=True)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
