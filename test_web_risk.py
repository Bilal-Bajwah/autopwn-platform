#!/usr/bin/env python3
"""Tests for web_risk (web scanner findings as risk inputs)."""
import sys

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


import web_findings
import web_risk

FAKE = [
    {"type": "Vulnerable web server version (CVE-2021-41773)", "severity": "critical", "port": 80},
    {"type": "Vulnerable web server version (cve-2023-25690)", "severity": "High", "port": 80},
    {"type": "Missing Rate Limiting", "severity": "medium", "port": 80},
    {"type": "Missing security header: x-frame-options", "severity": "low", "port": 80},
    {"type": "WAF detected", "severity": "info", "port": 80},
    {"type": "Unrated thing", "severity": "", "port": 80},
]
web_findings.load_findings = lambda scan_id, db_path=None: list(FAKE)
w = web_risk.load_web_vulns(5)
check("info and unrated skipped", len(w) == 4)
check("CVE extracted in upper case", w[0]["cve_id"] == "CVE-2021-41773" and w[1]["cve_id"] == "CVE-2023-25690")
check("severity normalised", w[1]["severity"] == "high")
check("no CVE gives empty id", w[2]["cve_id"] == "")
check("vulnerabilities-shaped keys",
      all(k in w[0] for k in ("id", "scan_id", "service_id", "cve_id", "description", "severity")))
check("scan id kept", all(x["scan_id"] == 5 for x in w))

db_rows = [{"cve_id": "CVE-2021-41773", "severity": "critical", "description": "x"}]
merged = web_risk.merge_vulns(db_rows, w)
check("duplicate CVE skipped", len(merged) == 4)
check("db rows come first", merged[0] is db_rows[0])
check("merge without db rows", len(web_risk.merge_vulns([], w)) == 4)
check("merge of nothing", web_risk.merge_vulns([], []) == [] and web_risk.merge_vulns(None, None) == [])
check("same web finding twice counted once", len(web_risk.merge_vulns([], [w[0], dict(w[0])])) == 1)

check("highest is critical", web_risk.highest_severity(merged) == "critical")
check("highest of lows", web_risk.highest_severity([{"severity": "low"}]) == "low")
check("highest of nothing", web_risk.highest_severity([]) is None)
check("severity counts", web_risk.severity_counts(w) ==
      {"critical": 1, "high": 1, "medium": 1, "low": 1})


def _boom(scan_id, db_path=None):
    raise RuntimeError("db down")


web_findings.load_findings = _boom
check("loader error gives empty list", web_risk.load_web_vulns(5) == [])

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
