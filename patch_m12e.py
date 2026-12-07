import os, shutil, py_compile, time, sys
os.chdir(os.path.expanduser("~/autopwn-platform"))
ts = time.strftime("%Y%m%d-%H%M%S")
bdir = f"backups/m12e-{ts}"

def load(p):
    return open(p, encoding="utf-8").read()

rg, cd = load("report_generator.py"), load("chart_data.py")
if "WEB_PRIORITY_RULES" in cd:
    print("already patched"); sys.exit(0)

def apply(src, items, label):
    for name, a, _ in items:
        n = src.count(a)
        if n != 1:
            print(f"ABORT ({label}): anchor '{name}' found {n} times (need 1). Nothing written."); sys.exit(1)
    for _, a, b in items:
        src = src.replace(a, b, 1)
    return src

rg_items = [
    ("impact wording",
     '            impact = ("No automated remediation has been applied yet. "\n'
     '                      f"{len(vulns)} vulnerabilities were identified "\n'
     '                      f"({n_crit} Critical, {n_high} High) and remain open. "\n'
     '                      "They should be remediated according to the roadmap "\n'
     '                      "in the technical report.")\n',
     '            impact = ("No automated remediation has been applied yet. "\n'
     '                      f"{len(vulns)} potential vulnerabilities were identified "\n'
     '                      f"({n_crit} Critical, {n_high} High) and remain open. "\n'
     '                      "They should be reviewed and remediated according to the "\n'
     '                      "roadmap in the technical report.")\n'),
    ("empty remediation table",
     '    t = Table(rows, hAlign="LEFT",\n'
     '              colWidths=[3.5 * cm, 3.5 * cm, 3 * cm, 6.2 * cm])\n'
     '    t.setStyle(TableStyle(style_cmds))\n'
     '    story.append(t)\n'
     '    story.append(Spacer(1, 20))\n',
     '    if len(rows) > 1:\n'
     '        t = Table(rows, hAlign="LEFT",\n'
     '                  colWidths=[3.5 * cm, 3.5 * cm, 3 * cm, 6.2 * cm])\n'
     '        t.setStyle(TableStyle(style_cmds))\n'
     '        story.append(t)\n'
     '    else:\n'
     '        story.append(Paragraph(\n'
     '            "No remediation actions were recorded for this scan.",\n'
     '            styles["Normal"]))\n'
     '    story.append(Spacer(1, 20))\n'),
]
cd_items = [
    ("categorize",
     'def categorize_web_type(name):\n'
     '    low = str(name or "").lower()\n'
     '    for cat, words in WEB_CATEGORY_RULES:\n',
     '# Checked BEFORE WEB_CATEGORY_RULES (first match wins), so specific\n'
     '# findings are not captured by a broader keyword such as "php".\n'
     'WEB_PRIORITY_RULES = [\n'
     '    ("Security Misconfiguration",\n'
     '     ["debug interface", "phpinfo", "trace method", "http trace"]),\n'
     '    ("Insecure Design", ["rate limit"]),\n'
     ']\n\n\n'
     'def categorize_web_type(name):\n'
     '    low = str(name or "").lower()\n'
     '    for cat, words in WEB_PRIORITY_RULES:\n'
     '        if any(w in low for w in words):\n'
     '            return cat\n'
     '    for cat, words in WEB_CATEGORY_RULES:\n'),
]
new_rg = apply(rg, rg_items, "report_generator.py")
new_cd = apply(cd, cd_items, "chart_data.py")

os.makedirs(bdir, exist_ok=True)
files = {"report_generator.py": new_rg, "chart_data.py": new_cd}
for p in files:
    shutil.copy(p, os.path.join(bdir, p))
for p, txt in files.items():
    open(p, "w", encoding="utf-8").write(txt)
try:
    for p in files:
        py_compile.compile(p, doraise=True)
except Exception as exc:
    for p in files:
        shutil.copy(os.path.join(bdir, p), p)
    print("COMPILE FAILED -> restored from backup:", exc); sys.exit(1)
print(f"m12e applied OK (backup: {bdir})")
