import os, re, shutil, py_compile, time, sys
os.chdir(os.path.expanduser("~/autopwn-platform"))
ts = time.strftime("%Y%m%d-%H%M%S")
bdir = f"backups/m12d-{ts}"

def load(p):
    return open(p, encoding="utf-8").read()

rg, cdsrc, rcs = load("report_generator.py"), load("chart_data.py"), load("report_charts.py")
if "_exposure_index_note" in rg:
    print("already patched"); sys.exit(0)

def apply(src, items, label):
    for name, a, _ in items:
        n = src.count(a)
        if n != 1:
            print(f"ABORT ({label}): anchor '{name}' found {n} times (need 1). Nothing written."); sys.exit(1)
    for _, a, b in items:
        src = src.replace(a, b, 1)
    return src

# ---------------- report_generator.py ----------------
NOTE_HELPER = r'''def _exposure_index_note(story, charts):
    """One-line explanation under the Before/After and Trend charts."""
    if not charts or not (charts.get("before_after") or charts.get("trend")):
        return
    note_style = ParagraphStyle(
        "exposure_note", parent=styles["Normal"], fontSize=8.5, leading=11,
        textColor=colors.HexColor("#555555"), spaceAfter=8)
    story.append(Paragraph(
        "Note: the Exposure Index (0-100) used in the Before/After and Trend "
        "charts is derived from the number and severity of findings. It is a "
        "simpler measure than the Composite Risk Score shown earlier, which "
        "also weighs asset criticality and other factors, so the two values "
        "differ by design.", note_style))


'''
OLD_IMPACT = ('            impact = ("No weaknesses required remediation. However, "\n'
              '                      f"{len(vulns)} potential vulnerabilities were identified "\n'
              '                      "and should be reviewed.")\n')
NEW_IMPACT = ('            n_crit = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "critical")\n'
              '            n_high = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "high")\n'
              '            impact = ("No automated remediation has been applied yet. "\n'
              '                      f"{len(vulns)} vulnerabilities were identified "\n'
              '                      f"({n_crit} Critical, {n_high} High) and remain open. "\n'
              '                      "They should be remediated according to the roadmap "\n'
              '                      "in the technical report.")\n')
OLD_KEY = ('    if not patched and not pending:\n'
           '        story.append(Paragraph(\n'
           '            "\u2022 No critical weaknesses required remediation.",\n'
           '            styles["Normal"]))\n')
NEW_KEY = ('    if not patched and not pending:\n'
           '        if vulns:\n'
           '            kc = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "critical")\n'
           '            kh = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "high")\n'
           '            story.append(Paragraph(\n'
           '                f"\u2022 {kc} Critical and {kh} High severity vulnerabilities were "\n'
           '                "identified and remain open.", styles["Normal"]))\n'
           '            story.append(Paragraph(\n'
           '                "\u2022 No automated remediation has been applied yet; see the "\n'
           '                "remediation roadmap in the technical report.", styles["Normal"]))\n'
           '        else:\n'
           '            story.append(Paragraph(\n'
           '                "\u2022 No vulnerabilities were identified in this scan.",\n'
           '                styles["Normal"]))\n')
OLD_AP = ('        else:\n'
          '            text += "All automatically fixable findings have been patched."\n')
NEW_AP = ('        elif patched:\n'
          '            text += "All automatically fixable findings have been patched."\n'
          '        else:\n'
          '            text += "No automated remediation has been applied yet; the findings remain open."\n')
rg_items = [
    ("note helper", "def _roadmap_section(story, vulns):\n", NOTE_HELPER + "def _roadmap_section(story, vulns):\n"),
    ("note call", '                    "Remediation Progress and Trend")\n',
     '                    "Remediation Progress and Trend")\n    _exposure_index_note(story, charts)\n'),
    ("banner", 'f"OVERALL RISK LEVEL: {risk.upper()}"', 'f"HIGHEST FINDING SEVERITY: {risk.upper()}"'),
    ("impact", OLD_IMPACT, NEW_IMPACT),
    ("key findings", OLD_KEY, NEW_KEY),
    ("attack path", OLD_AP, NEW_AP),
]
new_rg = apply(rg, rg_items, "report_generator.py")

# ---------------- chart_data.py ----------------
cd_items = [
    ("roadmap caption",
     '             "Suggested remediation windows: Critical within 7 days, High within 30, "\n'
     '             "Medium within 90, Low within 180.")',
     '             "Suggested remediation windows: Critical/High within 30 days, "\n'
     '             "Medium within 60 days, Low/Info within 90 days.")'),
]
new_cd = apply(cdsrc, cd_items, "chart_data.py")

# ---------------- report_charts.py ----------------
FMT_GAUGE = r'''def _fmt_gauge(value):
    """57.5 -> '57.5', 58.0 -> '58' (same figure the report prints)."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "0"
    text = f"{v:.1f}"
    return text[:-2] if text.endswith(".0") else text


'''
NEW_ROADMAP = r'''def _findings_label(n):
    if not n:
        return "none"
    return "1 finding" if n == 1 else f"{n} findings"


def chart_roadmap_timeline(sev_counts, output_path,
                           title="Remediation Roadmap"):
    plt = _plt()
    if plt is None:
        return None
    c = _merge_counts(sev_counts)
    # Same windows as the roadmap table in the report: 30 / 60 / 90 days.
    wins = [
        ("Critical / High (30 days)", "Critical" if c["Critical"] else "High",
         0, 30, c["Critical"] + c["High"]),
        ("Medium (60 days)", "Medium", 30, 60, c["Medium"]),
        ("Low / Info (90 days)", "Low", 60, 90, c["Low"] + c["Info"]),
    ]
    if sum(w[4] for w in wins) == 0:
        return _empty(plt, output_path, title, "No findings to schedule")
    fig, ax = plt.subplots(figsize=(6.5, 2.4))
    for i, (_, sev, a, b, n) in enumerate(wins):
        ax.barh(i, b - a, left=a, color=SEV_COLORS[sev] if n else GRID,
                height=0.55, edgecolor="white")
        ax.text(a + (b - a) / 2.0, i, _findings_label(n), ha="center",
                va="center", fontsize=9, fontweight="bold",
                color="white" if n else MUTED)
    ax.set_yticks(range(len(wins)))
    ax.set_yticklabels([w[0] for w in wins])
    ax.invert_yaxis()
    ax.set_xticks([0, 30, 60, 90])
    ax.set_xlim(0, 90)
    ax.set_xlabel("Days from report date")
    ax.xaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    _title(ax, title)
    return _save(plt, fig, output_path)'''
if rcs.count("def chart_gauge(score, output_path, grade=None, title=\"Overall Risk\",\n") != 1 \
   or rcs.count('    ax.text(0, -0.22, f"{s:.0f}", ha="center", va="center", fontsize=24,\n') != 1 \
   or rcs.count("def chart_roadmap_timeline(") != 1:
    print("ABORT (report_charts.py): gauge/roadmap anchors not unique. Nothing written."); sys.exit(1)
start = rcs.index("def chart_roadmap_timeline(")
m = re.search(r"\n\n\n(?=\S)", rcs[start:])
end = start + m.start() if m else len(rcs.rstrip("\n"))
if "P1  Immediate" not in rcs[start:end]:
    print("ABORT (report_charts.py): old roadmap function not recognised. Nothing written."); sys.exit(1)
tail = rcs[end:] or "\n"
new_rc = rcs[:start] + NEW_ROADMAP + tail
new_rc = new_rc.replace("def chart_gauge(score, output_path, grade=None, title=\"Overall Risk\",\n",
                        FMT_GAUGE + "def chart_gauge(score, output_path, grade=None, title=\"Overall Risk\",\n", 1)
new_rc = new_rc.replace('    ax.text(0, -0.22, f"{s:.0f}", ha="center", va="center", fontsize=24,\n',
                        '    ax.text(0, -0.22, _fmt_gauge(s), ha="center", va="center", fontsize=24,\n', 1)

# ---------------- write (backup first) ----------------
os.makedirs(bdir, exist_ok=True)
files = {"report_generator.py": new_rg, "chart_data.py": new_cd, "report_charts.py": new_rc}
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
print(f"m12d applied OK (backup: {bdir})")
