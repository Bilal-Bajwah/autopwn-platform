#!/usr/bin/env python3
"""Patch m12i: OS section call site, configurable masscan timeout, suite registration."""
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


FILES = ["report_generator.py", "scanner/extra_scans.py", "run_tests.sh"]
orig = {p: read(p) for p in FILES}
new = dict(orig)
notes = []

# 1) OS section call site (technical report, right after the MITRE section)
rg = orig["report_generator.py"]
if "add_os_section" in rg:
    notes.append("report_generator.py: pehle se patched")
else:
    pat = re.compile(r"^([ \t]+)_mitre_section\(story[^\n]*\)[ \t]*$", re.M)
    hits = list(pat.finditer(rg))
    if len(hits) != 1:
        where = [str(rg.count("\n", 0, h.start()) + 1) for h in hits]
        abort("_mitre_section(story...) call %d jagah mili (lines: %s), mujhe sirf 1 chahiye"
              % (len(hits), ", ".join(where) or "koi nahi"))
    hit = hits[0]
    defs = list(re.finditer(r"^def [^\n]*$", rg[:hit.start()], re.M))
    if not defs or "scan_id" not in rg[defs[-1].start():hit.start()]:
        abort("call ke upar wale function mein scan_id nazar nahi aaya")
    ind = hit.group(1)
    block = "\n".join([
        ind + "try:",
        ind + "    from report_os import add_os_section",
        ind + "    add_os_section(story, scan_id)",
        ind + "except Exception as _os_err:  # the OS section must never break a report",
        ind + "    import logging",
        ind + '    logging.getLogger(__name__).warning("OS section skipped: %s", _os_err)',
    ])
    new["report_generator.py"] = rg[:hit.end()] + "\n" + block + rg[hit.end():]
    notes.append("report_generator.py: OS section call line %d ke baad lagi"
                 % (rg.count("\n", 0, hit.start()) + 1))

# 2) masscan timeout from environment (default 180 s instead of fixed 300 s)
ex = orig["scanner/extra_scans.py"]
old_def = 'def run_masscan_sweep(target_ip, known_ports=(), ports="1-65535", rate=500, timeout=300):'
if "AUTOPWN_MASSCAN_TIMEOUT" in ex:
    notes.append("extra_scans.py: pehle se patched")
elif ex.count(old_def) != 1:
    abort("run_masscan_sweep ki def line exact match nahi hui")
else:
    new_def = (
        'def run_masscan_sweep(target_ip, known_ports=(), ports="1-65535", rate=500, timeout=None):\n'
        '    if timeout is None:\n'
        '        try:\n'
        '            timeout = int(os.environ.get("AUTOPWN_MASSCAN_TIMEOUT", "180"))\n'
        '        except ValueError:\n'
        '            timeout = 180'
    )
    new["scanner/extra_scans.py"] = ex.replace(old_def, new_def)
    notes.append("extra_scans.py: masscan timeout ab AUTOPWN_MASSCAN_TIMEOUT (default 180)")

# 3) register the new suite in run_tests.sh
rt = orig["run_tests.sh"]
if "test_os_section" in rt:
    notes.append("run_tests.sh: pehle se registered")
else:
    m = re.search(r"^(for suite in [^\n]*?)([ \t]*;[ \t]*do[ \t]*)$", rt, re.M)
    if m:
        new["run_tests.sh"] = rt[:m.end(1)] + " test_os_section" + rt[m.start(2):]
        notes.append("run_tests.sh: test_os_section register ho gaya")
    else:
        notes.append("run_tests.sh: suite list ki line nahi mili, test_os_section MANUAL add karna hoga")

bk = os.path.join("backups", "m12i-" + time.strftime("%Y%m%d-%H%M%S"))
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

print("PATCH m12i OK")
for n in notes:
    print(" -", n)
print("backup:", bk)
