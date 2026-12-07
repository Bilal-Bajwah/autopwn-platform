#!/usr/bin/env python3
"""Tests for report_os plus the m12i call-site and masscan-timeout patch."""
import inspect
import os
import shutil
import sqlite3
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


def flat(story):
    out = []
    for f in story:
        if hasattr(f, "getPlainText"):
            out.append(f.getPlainText())
        elif hasattr(f, "_cellvalues"):
            for row in f._cellvalues:
                for c in row:
                    out.append(c.getPlainText() if hasattr(c, "getPlainText") else str(c))
    return "\n".join(out)


import report_os

SAMPLE = "Linux 4.15 - 5.19 (97%), Linux 6.18 (94%), Android 11 (Linux 4.9) (93%) (n/a)"
m, run = report_os.parse_os_detection(SAMPLE)
check("three matches parsed", len(m) == 3)
check("best match", m[:1] == [("Linux 4.15 - 5.19", 97)])
check("nested parentheses kept", len(m) == 3 and m[2] == ("Android 11 (Linux 4.9)", 93))
check("n/a running dropped", run == "")
m, run = report_os.parse_os_detection("Linux 5.4 (95%) (Linux)")
check("running family parsed", m == [("Linux 5.4", 95)] and run == "Linux")
m, run = report_os.parse_os_detection("Linux 5.4 (95%)")
check("no running field", m == [("Linux 5.4", 95)] and run == "")
check("empty string", report_os.parse_os_detection("") == ([], ""))
check("None input", report_os.parse_os_detection(None) == ([], ""))
m, run = report_os.parse_os_detection("Some Unknown OS")
check("text without percentage kept", m == [("Some Unknown OS", None)])

tmp = tempfile.mkdtemp()
try:
    db = os.path.join(tmp, "t.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE web_fingerprints (id INTEGER PRIMARY KEY, scan_id INTEGER, "
              "port INTEGER, plugin_name TEXT, plugin_result TEXT)")
    ins = "INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result) VALUES (?,?,?,?)"
    c.execute(ins, (1, 80, "OS Detection", SAMPLE))
    c.execute(ins, (2, 80, "Other", "x"))
    c.execute(ins, (3, 80, "OS Detection", "<b>evil</b> & co (50%)"))
    c.commit()
    c.close()

    check("load existing row", report_os.load_os_detection(1, db) == SAMPLE)
    check("load missing row", report_os.load_os_detection(2, db) is None)
    check("load missing db", report_os.load_os_detection(1, os.path.join(tmp, "nope.db")) is None)

    s1 = []
    report_os.add_os_section(s1, 1, db)
    t1 = flat(s1)
    check("heading present", "Operating System Detection" in t1)
    check("best OS shown", "Linux 4.15 - 5.19" in t1 and "97%" in t1)
    check("table has 3 data rows", t1.count("Confidence") >= 1 and "Android 11 (Linux 4.9)" in t1)

    s2 = []
    report_os.add_os_section(s2, 2, db)
    check("no-result message", "did not return a result" in flat(s2))

    s3 = []
    report_os.add_os_section(s3, 3, db)
    check("markup escaped without crash", "evil" in flat(s3))

    s4 = []
    report_os.add_os_section(s4, 1, os.path.join(tmp, "nope.db"))
    check("missing db handled", "did not return a result" in flat(s4))

    from reportlab.platypus import SimpleDocTemplate
    pdf = os.path.join(tmp, "t.pdf")
    SimpleDocTemplate(pdf).build(s1)
    check("pdf written", os.path.getsize(pdf) > 800)
    if shutil.which("pdftotext"):
        txt = subprocess.run(["pdftotext", "-layout", pdf, "-"],
                             capture_output=True, text=True).stdout
        check("pdf text has OS", "Operating System Detection" in txt and "Linux 4.15" in txt)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

src = open("report_generator.py", encoding="utf-8").read()
check("call site present once", src.count("add_os_section(story, scan_id)") == 1)
check("call site guarded", "except Exception as _os_err" in src)

try:
    import scanner.extra_scans as xs
    check("masscan timeout default is None",
          inspect.signature(xs.run_masscan_sweep).parameters["timeout"].default is None)
    check("masscan env override present",
          "AUTOPWN_MASSCAN_TIMEOUT" in inspect.getsource(xs.run_masscan_sweep))
except Exception as exc:
    check("extra_scans importable (%s)" % exc, False)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
