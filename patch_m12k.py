#!/usr/bin/env python3
"""Patch m12k: consolidated report NameError fix + web findings + risk score."""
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


FILES = ["report_generator.py", "run_tests.sh"]
orig = {p: read(p) for p in FILES}
new = dict(orig)
notes = []

HELPER = '''def _with_web_findings(scan_id, vulns):
    """CVE rows plus web scanner findings, severities spelled like the vulnerabilities table."""
    try:
        from web_risk import load_web_vulns, merge_vulns
        keys = {str(k).lower(): k for k in SEVERITY_ORDER}
        web = load_web_vulns(scan_id)
        for w in web:
            w["severity"] = keys.get(w["severity"], w["severity"])
        return merge_vulns(vulns, web)
    except Exception:
        return vulns


'''

LOOP = '''    for sid in scan_ids:
        try:
            scan_row, services, vulns, remediations = _fetch_scan_data(sid)
            vulns = _with_web_findings(sid, vulns)
            risk = _risk_score(vulns, remediations)
            rd = _safe_compute_risk(sid)
            score_txt = (f" | Score {rd['risk_score']}/100 (Grade {rd['risk_grade']})"
                         if rd else "")
            story.append(Paragraph(
                f"Scan #{sid} - {scan_row['target_ip']} - Highest severity: {risk}{score_txt}",
                styles["Heading3"]))
            applied = sum(1 for r in remediations if r.get("status") == "applied")
            story.append(Paragraph(
                f"Services: {len(services)} | Findings: {len(vulns)} | "
                f"Remediation actions applied: {applied}",
                styles["Normal"]))
            story.append(Spacer(1, 10))
'''

src = orig["report_generator.py"]
if "def _with_web_findings(" in src:
    notes.append("report_generator.py: pehle se patched")
else:
    pat = re.compile(r"    for sid in scan_ids:\n        try:\n"
                     r"            _, services, vulns, attempts = _fetch_scan_data\(sid\)\n"
                     r".*?            story\.append\(Spacer\(1, 10\)\)\n", re.S)
    if len(pat.findall(src)) != 1:
        abort("consolidated loop %d baar mila, 1 chahiye" % len(pat.findall(src)))
    src = pat.sub(lambda m: LOOP, src, count=1)
    d = "def generate_consolidated_report(scan_ids, output_dir=None):"
    if src.count(d) != 1:
        abort("generate_consolidated_report def %d baar mili" % src.count(d))
    src = src.replace(d, HELPER + d)
    new["report_generator.py"] = src
    notes.append("report_generator.py: consolidated loop theek + web findings + risk score")

rt = orig["run_tests.sh"]
if "test_consolidated_report" in rt:
    notes.append("run_tests.sh: pehle se registered")
else:
    m = re.search(r"^(for suite in [^\n]*?)([ \t]*;[ \t]*do[ \t]*)$", rt, re.M)
    if m:
        new["run_tests.sh"] = rt[:m.end(1)] + " test_consolidated_report" + rt[m.start(2):]
        notes.append("run_tests.sh: test_consolidated_report register ho gaya")
    else:
        notes.append("run_tests.sh: suite list nahi mili, MANUAL add karna hoga")

bk = os.path.join("backups", "m12k-" + time.strftime("%Y%m%d-%H%M%S"))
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

print("PATCH m12k OK")
for n in notes:
    print(" -", n)
print("backup:", bk)
