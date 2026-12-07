#!/usr/bin/env python3
"""Consolidated report: no NameError, scores and web findings included (m12k)."""
import os
import shutil
import subprocess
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


import report_generator as rg
import web_findings

src = open("report_generator.py", encoding="utf-8").read()
check("old undefined-name unpack removed", "_, services, vulns, attempts = _fetch_scan_data(sid)" not in src)
check("web helper defined once", src.count("def _with_web_findings(") == 1)

orig = web_findings.load_findings
web_findings.load_findings = lambda sid, db_path=None: [
    {"type": "Vulnerable web server version (CVE-2021-41773)", "severity": "critical", "port": 80},
    {"type": "Missing Rate Limiting", "severity": "medium", "port": 80},
    {"type": "WAF detected", "severity": "info", "port": 80},
]
try:
    out = rg._with_web_findings(1, [])
    check("info finding skipped", len(out) == 2)
    sev = [v["severity"] for v in out]
    check("severity spelled like the vulnerabilities table",
          all(s in rg.SEVERITY_ORDER for s in sev))
    check("risk label from merged findings",
          rg._risk_score(out, []) in ("Critical", "critical"))
    dup = rg._with_web_findings(1, [{"cve_id": "CVE-2021-41773", "severity": "Critical"}])
    check("duplicate CVE not repeated", len(dup) == 2)
finally:
    web_findings.load_findings = orig

tmp = tempfile.mkdtemp()
try:
    from database import get_connection
    conn = get_connection()
    row = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        check("no scans in db: end-to-end skipped", True)
    else:
        sid = row[0]
        path = rg.generate_consolidated_report([sid], output_dir=tmp)
        check("pdf written", os.path.exists(path) and os.path.getsize(path) > 800)
        if shutil.which("pdftotext"):
            text = subprocess.run(["pdftotext", "-layout", path, "-"],
                                  capture_output=True, text=True).stdout
            check("scan line present", "Scan #%d" % sid in text)
            check("no error line", "ERROR" not in text)
            check("services and findings counts shown", "Services:" in text and "Findings:" in text)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
