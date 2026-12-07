"""Charts inside the executive and technical PDF reports."""
import os, sys, shutil, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("     FAIL:", name)


import report_generator as rg
import chart_data as cd
from reportlab.platypus import SimpleDocTemplate, KeepTogether, Image
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm

tmp = tempfile.mkdtemp(prefix="m12a_")
V = [{"id": i, "severity": s, "affected_service": svc} for i, (s, svc) in enumerate([
    ("Critical", "vsftpd 2.3.4"), ("Critical", "Samba smbd 3.0.20"), ("High", "vsftpd 2.3.4"),
    ("High", "Apache httpd 2.2.8"), ("Medium", "Apache httpd 2.2.8"), ("Low", "OpenSSH 4.7p1")], 1)]
R = [{"id": 1, "vulnerability_id": 1, "status": "applied"}]
W = [{"plugin_name": n, "plugin_result": f"severity={s}"} for n, s in [
    ("SQL injection", "high"), ("Reflected XSS", "medium"), ("Clickjacking", "medium")]]

ex = cd.build_from_inputs(999, V, R, W, tmp, "executive", risk_score=57.5, risk_grade="C",
                          trend=[("#1", 80), ("#2", 60)])
te = cd.build_from_inputs(999, V, R, W, tmp, "technical")

# caption helpers
check("gauge caption keeps decimal", "57.5" in ex["gauge"]["caption"])
check("score int has no decimal", cd._fmt_score(71) == "71" and cd._fmt_score(71.0) == "71")
check("score invalid", cd._fmt_score(None) == "N/A")
check("grammar singular", "1 awaits approval" in cd.takeaway_remediation({"Fixed": 1, "Open": 1, "Pending": 1}))
check("grammar singular open", "1 remains open" in cd.takeaway_remediation({"Fixed": 1, "Open": 1, "Pending": 1}))
check("grammar plural", "2 await approval" in cd.takeaway_remediation({"Fixed": 1, "Open": 1, "Pending": 2}))

# _charts_section behaviour
s1 = []
rg._charts_section(s1, ex, ("gauge", "severity_donut"), "Risk at a Glance")
blocks = [x for x in s1 if isinstance(x, KeepTogether)]
check("one block per chart", len(blocks) == 2)
imgs = [c for b in blocks for c in getattr(b, "_content", []) if isinstance(c, Image)]
check("images present", len(imgs) == 2)
check("image width fits frame", all(i.drawWidth <= 15 * cm + 1 for i in imgs))
check("image height capped", all(i.drawHeight <= 10.5 * cm + 1 for i in imgs))
s2 = []
rg._charts_section(s2, {}, ("gauge",), "X")
check("empty charts add nothing", s2 == [])
s3 = []
rg._charts_section(s3, ex, ("nope",), "X")
check("unknown key adds nothing", s3 == [])
s4 = []
rg._charts_section(s4, {"gauge": {"path": "/nonexistent.png", "title": "t", "caption": "c"}}, ("gauge",), "X")
check("missing file skipped", s4 == [])
evil = {"gauge": dict(ex["gauge"], caption="5 < 6 & <x> done", title="A & B")}
s5 = []
rg._charts_section(s5, evil, ("gauge",), "Escaping")
pdf = os.path.join(tmp, "escape.pdf")
try:
    SimpleDocTemplate(pdf, pagesize=A4).build(s5)
    ok = os.path.getsize(pdf) > 1000
except Exception:
    ok = False
check("special characters survive PDF build", ok)

# failure of the chart engine must not break reports
orig = cd.build_report_charts
cd.build_report_charts = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
check("engine error returns {}", rg._build_report_charts(1, "executive", None, tmp) == {})
cd.build_report_charts = orig

# real scan: PDFs contain the charts
conn = rg._get_connection()
try:
    row = conn.execute("SELECT scan_id, COUNT(*) n FROM vulnerabilities GROUP BY scan_id "
                       "ORDER BY n DESC LIMIT 1").fetchone()
finally:
    conn.close()
if row:
    sid = row[0]
    rd = rg._safe_compute_risk(sid)
    d_with = os.path.join(tmp, "with")
    d_base = os.path.join(tmp, "base")
    for aud, fn, fname in (("executive", rg.generate_executive_report, f"executive_report_scan_{sid}.pdf"),
                           ("technical", rg.generate_technical_report, f"technical_report_scan_{sid}.pdf")):
        charts = rg._build_report_charts(sid, aud, rd if aud == "executive" else None, d_with)
        n = len([c for c in charts.values() if os.path.exists(c["path"])])
        check(f"{aud}: charts produced", n >= 4)
        if aud == "executive" and rd:
            check("executive gauge matches composite score",
                  cd._fmt_score(rd["risk_score"]) in charts["gauge"]["caption"])
        fn(sid, d_with)
        saved = rg._build_report_charts
        rg._build_report_charts = lambda *a, **k: {}
        try:
            fn(sid, d_base)
        finally:
            rg._build_report_charts = saved
        pw, pb = os.path.join(d_with, fname), os.path.join(d_base, fname)
        check(f"{aud}: both PDFs exist", os.path.exists(pw) and os.path.exists(pb))
        if os.path.exists(pw) and os.path.exists(pb):
            diff = open(pw, "rb").read().count(b"/Subtype /Image") - open(pb, "rb").read().count(b"/Subtype /Image")
            check(f"{aud}: PDF embeds the charts (image diff {diff} for {n} charts)", n <= diff <= 2 * n)
            check(f"{aud}: PDF with charts is larger", os.path.getsize(pw) > os.path.getsize(pb))
else:
    print("     (no scan with vulnerabilities in DB: real-scan checks skipped)")

_saved = rg.CFG.get("enable_charts", True)
rg.CFG["enable_charts"] = False
check("enable_charts=False disables charts", rg._build_report_charts(1, "executive", None, tmp) == {})
rg.CFG["enable_charts"] = _saved

shutil.rmtree(tmp, ignore_errors=True)
print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
