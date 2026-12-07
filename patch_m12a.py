import os, shutil, py_compile, time, sys
os.chdir(os.path.expanduser("~/autopwn-platform"))
ts = time.strftime("%Y%m%d-%H%M%S")
bdir = f"backups/m12a-{ts}"
os.makedirs(bdir, exist_ok=True)

def load(p):
    return open(p, encoding="utf-8").read()

rg = load("report_generator.py")
cdsrc = load("chart_data.py")
if "_charts_section" in rg:
    print("already patched: report_generator.py"); sys.exit(0)

HELPER = r'''# ============================================================
# [30] REPORT CHARTS (graphs placed inside the PDF reports)
# ============================================================
def _build_report_charts(scan_id, audience, risk_data=None, out_root=None):
    """Return {key: {"path", "title", "caption"}} for the given audience.

    Returns {} when charts cannot be produced (matplotlib missing, data
    error, ...). A chart problem must never stop the PDF from being built.
    """
    try:
        import chart_data
        out_dir = os.path.join(out_root or CFG["output_dir"], "charts")
        score = grade = None
        if risk_data:
            score = risk_data.get("risk_score")
            grade = risk_data.get("risk_grade")
        return chart_data.build_report_charts(
            scan_id, out_dir, audience, score, grade) or {}
    except Exception as exc:
        logging.getLogger("report_generator").warning(
            "chart generation skipped for scan %s: %s", scan_id, exc)
        return {}


def _charts_section(story, charts, keys, heading,
                    width_cm=15.0, max_height_cm=10.5):
    """Append the requested charts (title, image, caption) to the story.

    Each chart is wrapped in KeepTogether so a title never ends up on a
    different page than its image. Missing charts or files are skipped.
    """
    if not charts:
        return
    try:
        from reportlab.lib.utils import ImageReader
        from reportlab.platypus import Image as _Img, KeepTogether as _Keep
        from xml.sax.saxutils import escape as _esc
    except Exception:
        return
    cap_style = ParagraphStyle(
        "chart_caption", parent=styles["Normal"], fontSize=9, leading=12,
        textColor=colors.HexColor("#555555"), spaceAfter=8)
    blocks = []
    for key in keys:
        item = charts.get(key)
        if not item:
            continue
        path = item.get("path")
        if not path or not os.path.exists(path):
            continue
        try:
            iw, ih = ImageReader(path).getSize()
            w = width_cm * cm
            h = w * ih / float(iw)
            limit = max_height_cm * cm
            if h > limit:
                h = limit
                w = h * iw / float(ih)
            blocks.append([
                Paragraph("<b>%s</b>" % _esc(str(item.get("title", key))),
                          styles["Heading3"]),
                _Img(path, width=w, height=h),
                Paragraph(_esc(str(item.get("caption", ""))), cap_style),
            ])
        except Exception as exc:
            logging.getLogger("report_generator").warning(
                "chart %s skipped: %s", key, exc)
    if not blocks:
        return
    blocks[0].insert(0, Paragraph(heading, styles["Heading2"]))
    for blk in blocks:
        story.append(_Keep(blk))
    story.append(Spacer(1, 10))


'''

def apply(src, items, label):
    for name, anchor, new in items:
        n = src.count(anchor)
        if n != 1:
            print(f"ABORT ({label}): anchor '{name}' found {n} times (need exactly 1). Nothing written.")
            sys.exit(1)
    for name, anchor, new in items:
        src = src.replace(anchor, new, 1)
    return src

R_ANCHOR = "def _roadmap_section(story, vulns):\n"
rg_items = [
    ("helpers", R_ANCHOR, HELPER + R_ANCHOR),
    ("exec_build",
     "    # --- Composite Risk ---\n    risk_data = _safe_compute_risk(scan_id)\n",
     "    # --- Composite Risk ---\n    risk_data = _safe_compute_risk(scan_id)\n"
     "    charts = _build_report_charts(scan_id, \"executive\", risk_data, output_dir)\n"),
    ("exec_glance",
     "    # --- Business impact ---\n",
     "    _charts_section(story, charts, (\"gauge\", \"severity_donut\"), \"Risk at a Glance\")\n"
     "    # --- Business impact ---\n"),
    ("exec_progress",
     "    # --- Financial impact ---\n",
     "    _charts_section(story, charts, (\"remediation\", \"before_after\", \"trend\"),\n"
     "                    \"Remediation Progress and Trend\")\n"
     "    # --- Financial impact ---\n"),
    ("tech_build",
     "    filename = os.path.join(output_dir, f\"technical_report_scan_{scan_id}.pdf\")\n",
     "    charts = _build_report_charts(scan_id, \"technical\", None, output_dir)\n\n"
     "    filename = os.path.join(output_dir, f\"technical_report_scan_{scan_id}.pdf\")\n"),
    ("tech_overview",
     "    _scope_page(story, scan)\n",
     "    _scope_page(story, scan)\n"
     "    _charts_section(story, charts, (\"severity_bar\", \"services\"), \"Findings Overview\")\n"),
    ("tech_web",
     "    # --- Web application findings (Module 8 scanner) ---\n",
     "    _charts_section(story, charts, (\"web_heatmap\",), \"Web Findings Overview\")\n"
     "    # --- Web application findings (Module 8 scanner) ---\n"),
    ("tech_roadmap",
     "    # --- Roadmap ---\n    _roadmap_section(story, vulns)\n",
     "    _charts_section(story, charts, (\"roadmap\",), \"Remediation Timeline\")\n"
     "    # --- Roadmap ---\n    _roadmap_section(story, vulns)\n"),
]

OLD_REM = ('    return (f"{fixed} of {total} findings ({pct}%) are remediated; "\n'
           '            f"{status.get(\'Open\', 0)} remain open and {status.get(\'Pending\', 0)} await approval.")')
NEW_REM = ('    open_n = status.get("Open", 0)\n'
           '    pend_n = status.get("Pending", 0)\n'
           '    return (f"{fixed} of {total} findings ({pct}%) are remediated; "\n'
           '            f"{open_n} {\'remains\' if open_n == 1 else \'remain\'} open and "\n'
           '            f"{pend_n} {\'awaits\' if pend_n == 1 else \'await\'} approval.")')
FMT = '''def _fmt_score(score):
    """57.5 -> '57.5', 71.0 -> '71' so captions match the report figure."""
    try:
        f = float(score)
    except (TypeError, ValueError):
        return "N/A"
    return str(int(f)) if f == int(f) else f"{f:.1f}"


'''
cd_items = [
    ("fmt_score", "def severity_counts(vulns):\n", FMT + "def severity_counts(vulns):\n"),
    ("remediation_caption", OLD_REM, NEW_REM),
    ("gauge_caption", 'f"Overall risk score {float(score):.0f}/100.")',
     'f"Overall risk score {_fmt_score(score)}/100.")'),
]

new_rg = apply(rg, rg_items, "report_generator.py")
new_cd = apply(cdsrc, cd_items, "chart_data.py")

for p in ("report_generator.py", "chart_data.py"):
    shutil.copy(p, os.path.join(bdir, p))
open("report_generator.py", "w", encoding="utf-8").write(new_rg)
open("chart_data.py", "w", encoding="utf-8").write(new_cd)
try:
    py_compile.compile("report_generator.py", doraise=True)
    py_compile.compile("chart_data.py", doraise=True)
except Exception as exc:
    for p in ("report_generator.py", "chart_data.py"):
        shutil.copy(os.path.join(bdir, p), p)
    print("COMPILE FAILED -> restored from backup:", exc)
    sys.exit(1)
print(f"m12a applied OK (backup: {bdir})")
