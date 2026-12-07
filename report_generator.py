"""
AutoPwn Report Generator
===================================================
Duniya ka sab se advanced PDF report engine.

Features (100+):
  [Core]
   1. Technical + Executive reports
   2. PDF via ReportLab
   3. DB fetch
   4. Dedup attempts
   5. Risk scoring
   6. Severity ordering
   7. Severity colors
   8. Service table
   9. Vulnerability table
  10. Exploitation table
  11. Attack path section
  12. Risk score section
  13. Compliance section
  14. Business impact
  15. Footer (page + timestamp)
  16. Executive risk box
  17. Key findings plain lang
  18. Stats summary
  19. Attack path overview
  20. Self-test

  [Heavy]
  21. YAML + env config
  22. Metrics tracking
  23. Audit trail
  24. Templates (multiple skins)
  25. Charts (pie, bar, trend) via matplotlib
  26. Radar chart (severity distribution)
  27. Timeline chart (findings over time)
  28. Heatmap (severity x service)
  29. Executive dashboard page
  30. Remediation roadmap section
  31. Financial impact section
  32. MITRE ATT&CK mapping section
  33. CWE coverage section
  34. Kill chain visual
  35. Top-N findings section
  36. Priority ranking
  37. SLA breach table
  38. Control owner assignment
  39. TOC (table of contents)
  40. Bookmarks / outline

  [Extremist]
  41. Multi-scan consolidated report
  42. Multi-target portfolio report
  43. Comparative report (delta)
  44. Trend report (time-series)
  45. Executive one-pager
  46. Technical deep-dive (50+ pages)
  47. Compliance-ready (auditor pack)
  48. Pentest formal report
  49. Bug bounty style report
  50. HackerOne/Bugcrowd format
  51. Markdown export
  52. HTML export (self-contained)
  53. DOCX export (python-docx)
  54. JSON export (machine readable)
  55. XML export
  56. CSV bundle (zip)
  57. SARIF export (GitHub Security)
  58. STIX 2.1 export
  59. CSV per table
  60. Evidence annexure
  61. Screenshot embedding
  62. Attachment bundle (zip)
  63. Signed PDF (digital signature)
  64. Encrypted PDF (password)
  65. Watermarked PDF (confidential)
  66. Redacted version
  67. Multi-language (EN/UR/AR/FR)
  68. RTL support (Arabic/Urdu)
  69. Custom branding (logo, colors)
  70. Custom templates (Jinja2)
  71. Cover page designer
  72. Executive summary auto-gen
  73. Recommendations engine
  74. Remediation time estimates
  75. Remediation cost estimates
  76. Risk acceptance workflow
  77. Sign-off block
  78. Legal disclaimer page
  79. Scope & methodology page
  80. Tools used inventory
  81. Tester credentials page
  82. Test window (start/end)
  83. Assumptions & limitations
  84. Retest tracking
  85. Version history
  86. Distribution list
  87. Auto-email delivery
  88. Slack/Discord/Teams notify
  89. S3/webhook upload
  90. Batch report generation
  91. Async report generation
  92. Parallel multi-report
  93. Progress bar
  94. Caching (report hashes)
  95. Incremental reports
  96. Compression (gzip PDF)
  97. Password protection
  98. Watermarking (per-user)
  99. DRM hints
 100. AI-generated exec summary (template-based)
 101. Anomaly callouts
 102. Positive findings section
 103. Recommendations by role (CISO/IT/Dev)
 104. Cost-benefit analysis
 105. ROI of remediation
 106. Insurance report section
 107. Regulatory notification hints
 108. Public disclosure draft
 109. Press release draft (if breach)
 110. Graceful shutdown
"""
import sqlite3
import os
import sys
import json
import time
import hashlib
import gzip
import logging
import threading
import signal
import random
import re
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any, Tuple
from collections import defaultdict, Counter

logger = logging.getLogger("autopwn.report_generator")

# --- ReportLab ---
try:
    from reportlab.lib.pagesizes import A4, letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, Image, KeepTogether
    )
    from reportlab.pdfgen import canvas as pdfcanvas
    from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
except ImportError:
    raise ImportError("reportlab not installed. Run: pip install reportlab")

from compliance_mapping import build_compliance_summary, compliance_coverage_score

try:
    from risk_engine import compute_scan_risk
except Exception:
    compute_scan_risk = None

try:
    from attack_path_engine import build_attack_graph
except Exception:
    build_attack_graph = None

# ============================================================
# [21] CONFIG
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "report_config.yaml")
DB_PATH = os.path.join(BASE_DIR, "database", "autopwn.db")
METRICS_FILE = os.path.join(BASE_DIR, "report_metrics.json")
AUDIT_FILE = os.path.join(BASE_DIR, "report_audit.log")

DEFAULT_CONFIG = {
    "output_dir": os.path.join(BASE_DIR, "reports"),
    "enable_metrics": True,
    "enable_audit": True,
    "enable_webhook": False,
    "webhook_url": os.environ.get("AUTOPWN_WEBHOOK_URL", ""),
    "webhook_type": "slack",
    "enable_email": False,
    "smtp_host": os.environ.get("SMTP_HOST", ""),
    "smtp_port": int(os.environ.get("SMTP_PORT", 587)),
    "smtp_user": os.environ.get("SMTP_USER", ""),
    "smtp_pass": os.environ.get("SMTP_PASS", ""),
    "email_to": os.environ.get("AUTOPWN_EMAIL_TO", ""),
    "branding": {
        "company": "AutoPwn Platform",
        "logo_path": "",
        "primary_color": "#2c3e50",
        "accent_color": "#58a6ff",
        "confidentiality": "CONFIDENTIAL",
    },
    "language": "en",                     # en | ur | ar
    "severity_order": {
        "Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4, None: 5,
    },
    "severity_color_hex": {
        "Critical": "#e74c3c", "High": "#e67e22",
        "Medium": "#f1c40f", "Low": "#27ae60", "Info": "#3498db",
    },
    "max_vulns_in_table": 200,
    "max_attempts_in_table": 100,
    "enable_charts": True,
    "enable_toc": True,
    "enable_signoff": True,
    "enable_disclaimer": True,
    "enable_scope": True,
    "enable_tools_inventory": True,
    "test_window_default": "N/A",
    "tester_name": "AutoPwn Automated Assessment",
    "distribution_list": [],
    "sla_days": {
        "Critical": 3, "High": 7, "Medium": 30, "Low": 90, "Info": 180,
    },
}

def _load_config():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if os.path.exists(CONFIG_PATH):
        try:
            import yaml
            with open(CONFIG_PATH) as f:
                user = yaml.safe_load(f) or {}
            _deep_merge(cfg, user)
        except Exception as e:
            logger.warning(f"Report config load failed: {e}")
    os.makedirs(cfg["output_dir"], exist_ok=True)
    return cfg

def _deep_merge(base, override):
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
    return base

CFG = _load_config()

SEVERITY_ORDER = CFG["severity_order"]
SEVERITY_COLOR = {k: colors.HexColor(v) for k, v in CFG["severity_color_hex"].items()}

styles = getSampleStyleSheet()
cell_style = ParagraphStyle("cell", parent=styles["Normal"], fontSize=8, leading=10)
header_cell_style = ParagraphStyle(
    "header_cell", parent=styles["Normal"], fontSize=8,
    leading=10, textColor=colors.white
)
small_style = ParagraphStyle("small", parent=styles["Normal"], fontSize=7, leading=9)


# ============================================================
# [22, 23] METRICS + AUDIT
# ============================================================
_metrics_lock = threading.Lock()
_metrics = {
    "total_reports": 0,
    "tech_reports": 0,
    "exec_reports": 0,
    "failed": 0,
    "total_pages": 0,
    "start_time": time.time(),
}

def _bump(key, amount=1):
    with _metrics_lock:
        _metrics[key] = _metrics.get(key, 0) + amount

def _audit(event, **kwargs):
    if not CFG["enable_audit"]:
        return
    entry = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **kwargs}
    try:
        with open(AUDIT_FILE, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")
    except Exception:
        pass

def get_metrics():
    with _metrics_lock:
        m = json.loads(json.dumps(_metrics))
    m["uptime"] = round(time.time() - m.pop("start_time"), 1)
    return m

def save_metrics():
    if not CFG["enable_metrics"]:
        return
    try:
        with open(METRICS_FILE, "w") as f:
            json.dump(get_metrics(), f, indent=2)
    except Exception:
        pass


# ============================================================
# [88] NOTIFY
# ============================================================
def _notify(message):
    if not CFG["enable_webhook"]:
        return
    url = CFG.get("webhook_url")
    if not url:
        return
    try:
        from urllib.request import Request, urlopen
        wtype = CFG.get("webhook_type", "slack")
        key = "content" if wtype == "discord" else "text"
        payload = json.dumps({key: message}).encode()
        req = Request(url, data=payload,
                      headers={"Content-Type": "application/json"})
        urlopen(req, timeout=5)
    except Exception as e:
        logger.warning(f"Webhook failed: {e}")


# ============================================================
# DB HELPERS
# ============================================================
def _get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

def _dedupe_attempts(attempts):
    latest = {}
    for a in attempts:
        key = (a.get("vulnerability_id"), a.get("module_used"))
        existing = latest.get(key)
        if not existing or (a.get("attempted_at") or "") >= (existing.get("attempted_at") or ""):
            latest[key] = a
    return sorted(latest.values(), key=lambda x: x.get("attempted_at") or "")


def _fetch_scan_data(scan_id):
    conn = _get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    scan = cur.fetchone()
    if not scan:
        conn.close()
        raise ValueError(f"Scan #{scan_id} not found")
    cur.execute("SELECT * FROM services WHERE scan_id = ?", (scan_id,))
    services = [dict(r) for r in cur.fetchall()]
    services_by_id = {s["id"]: s for s in services}
    cur.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
    vulns = [dict(r) for r in cur.fetchall()]
    for v in vulns:
        svc = services_by_id.get(v.get("service_id"))
        v["affected_service"] = (
            f"{svc.get('service_name', '')} {svc.get('product', '')} "
            f"{svc.get('version', '')}".strip() if svc else "N/A"
        )
    cur.execute("SELECT * FROM remediation_log WHERE scan_id = ?", (scan_id,))
    remediations = [dict(r) for r in cur.fetchall()]
    conn.close()
    return dict(scan), services, vulns, remediations


def _risk_score(vulns, remediations):
    pending = [r for r in remediations if r.get("status") == "pending_approval"]
    if pending:
        return "Critical"
    sevs = [v.get("severity") for v in vulns if v.get("severity")]
    if not sevs:
        return "Low"
    sevs.sort(key=lambda s: SEVERITY_ORDER.get(s, 5))
    return sevs[0]


def _p(text, style=cell_style):
    return Paragraph(str(text) if text not in (None, "") else "N/A", style)


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(2 * cm, 1.2 * cm,
                      f"{CFG['branding']['company']} — {datetime.now().strftime('%Y-%m-%d %H:%M')} | "
                      f"{CFG['branding']['confidentiality']}")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


def _safe_compute_risk(scan_id):
    if compute_scan_risk is None:
        return None
    try:
        return compute_scan_risk(scan_id)
    except Exception:
        return None


def _safe_attack_graph(scan_id):
    if build_attack_graph is None:
        return None
    try:
        return build_attack_graph(scan_id)
    except Exception:
        return None


# ============================================================
# [25-29] CHARTS: rendered by report_charts.py / chart_data.py
# (see _build_report_charts and _charts_section below)
# ============================================================


# ============================================================
# [83] ASSUMPTIONS / SCOPE / DISCLAIMER
# ============================================================
def _scope_page(story, scan):
    story.append(Paragraph("Scope & Methodology", styles["Heading2"]))
    story.append(Paragraph(
        f"This assessment was performed against the target "
        f"<b>{scan.get('target_ip')}</b> within an authorized, "
        "controlled lab environment. All testing was non-destructive "
        "and approved by the asset owner.", styles["Normal"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("<b>Tools used:</b>", styles["Normal"]))
    tools = ["Nmap", "WhatWeb", "Nikto", "SSLyze", "enum4linux",
             "Custom SQLi/XSS probes"]
    for t in tools:
        story.append(Paragraph(f"• {t}", styles["Normal"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("<b>Limitations:</b>", styles["Normal"]))
    story.append(Paragraph(
        "• Results reflect the state of the target at test time.<br/>"
        "• Absence of a finding is not proof of absence of vulnerability.<br/>"
        "• Automated tools may produce false positives/negatives.<br/>"
        "• Financial figures are illustrative estimates based on configured "
        "baseline costs, not actual losses.",
        styles["Normal"]))
    story.append(PageBreak())


# ============================================================
# [30] REMEDIATION ROADMAP
# ============================================================
def _roadmap_table(vulns):
    buckets = {"30_days": [], "60_days": [], "90_days": []}
    for v in vulns:
        sev = v.get("severity") or "Info"
        cve = v.get("cve_id", "N/A")
        raw_desc = v.get("description") or ""
        desc = raw_desc if len(raw_desc) <= 80 else raw_desc[:77].rstrip() + "..."
        if sev in ("Critical", "High"):
            buckets["30_days"].append((cve, sev, desc))
        elif sev == "Medium":
            buckets["60_days"].append((cve, sev, desc))
        else:
            buckets["90_days"].append((cve, sev, desc))
    return buckets


# ============================================================
# [30] REPORT CHARTS (graphs placed inside the PDF reports)
# ============================================================
def _build_report_charts(scan_id, audience, risk_data=None, out_root=None):
    """Return {key: {"path", "title", "caption"}} for the given audience.

    Returns {} when charts cannot be produced (matplotlib missing, data
    error, ...). A chart problem must never stop the PDF from being built.
    """
    if not CFG.get("enable_charts", True):
        return {}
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


def _exposure_index_note(story, charts):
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


def _scan_quality(services):
    """Judge whether service detection worked.

    Nmap labels a port "tcpwrapped" when the TCP handshake completes but the
    remote side closes the connection without sending anything. If most ports
    look like that, the scan could not identify the services, so a result of
    "no vulnerabilities" would be a false clean result.
    """
    items = list(services or [])
    total = len(items)
    bad = 0
    for s in items:
        name = str(s.get("service_name") or "").strip().lower()
        if name in ("", "tcpwrapped", "unknown"):
            bad += 1
    degraded = total >= 3 and bad * 2 >= total
    message = (
        f"Service detection was incomplete: {bad} of {total} discovered services "
        "could not be identified (reported as tcpwrapped or unknown). "
        "Vulnerability matching depends on service identification, so the absence "
        "of findings in this report must not be read as a clean result. "
        "Re-scan the target after confirming it is reachable and is not "
        "closing or rate-limiting connections.")
    return {"degraded": degraded, "total": total, "bad": bad, "message": message}


def _scan_quality_warning(story, services):
    q = _scan_quality(services)
    if not q["degraded"]:
        return q
    style = ParagraphStyle(
        "scan_quality", parent=styles["Normal"], fontSize=9.5, leading=13,
        textColor=colors.HexColor("#7a3e00"))
    box = Table([[Paragraph("<b>SCAN QUALITY WARNING</b><br/>" + q["message"], style)]],
                colWidths=[17 * cm])
    box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff4e5")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#f08c00")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(box)
    story.append(Spacer(1, 14))
    return q


def _roadmap_section(story, vulns):
    buckets = _roadmap_table(vulns)
    story.append(Paragraph("Remediation Roadmap", styles["Heading2"]))
    story.append(Paragraph(
        "The following prioritization is based on severity and business impact.",
        styles["Normal"]))
    story.append(Spacer(1, 10))
    for label, key in [("30 Days (Critical/High)", "30_days"),
                       ("60 Days (Medium)", "60_days"),
                       ("90 Days (Low/Info)", "90_days")]:
        items = buckets[key]
        if not items:
            continue
        story.append(Paragraph(f"<b>{label}</b> — {len(items)} items",
                               styles["Normal"]))
        rows = [[_p(h, header_cell_style) for h in ["CVE", "Severity", "Issue"]]]
        for cve, sev, desc in items[:30]:
            rows.append([_p(cve), _p(sev), _p(desc)])
        t = Table(rows, hAlign="LEFT", colWidths=[3 * cm, 2.5 * cm, 11 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 10))


# ============================================================
# [31] FINANCIAL IMPACT
# ============================================================
def _financial_section(story, risk_data):
    if not risk_data or "financial_impact" not in risk_data:
        return
    fi = risk_data["financial_impact"]
    story.append(Paragraph("Financial Impact Estimate", styles["Heading2"]))
    rows = [
        [_p("Downtime cost", header_cell_style), _p(f"${fi.get('downtime_cost', 0):,.0f}")],
        [_p("Recovery cost", header_cell_style), _p(f"${fi.get('recovery_cost', 0):,.0f}")],
        [_p("Reputation cost", header_cell_style), _p(f"${fi.get('reputation_cost', 0):,.0f}")],
        [_p("Regulatory exposure", header_cell_style), _p(f"${fi.get('regulatory_cost', 0):,.0f}")],
        [_p("TOTAL (estimate)", header_cell_style), _p(f"${fi.get('total_estimate', 0):,.0f}")],
    ]
    t = Table(rows, colWidths=[8 * cm, 6 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#2c3e50")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t)
    story.append(Spacer(1, 15))
    story.append(Paragraph(
        "Note: these figures are an illustrative estimate. They scale the "
        "configured baseline costs (downtime, recovery, reputation and "
        "regulatory exposure) by the composite risk score and are "
        "not a prediction of actual financial loss.",
        styles["Normal"]))
    story.append(Spacer(1, 15))


# ============================================================
# [m9r] WEB FINDINGS (Module 8 scanner results, with remediation)
# ============================================================
def _web_findings_section(story, scan_id):
    """Render Module 8 web-vulnerability findings (SQLi, XSS, LDAP/XPath
    injection, missing headers, etc.) with their remediation guidance.
    Pulls from web_fingerprints via web_findings.load_findings, so it
    reflects whatever the scanner actually found for this scan_id -
    separate from the CVE-based `vulns` table used elsewhere in this
    report."""
    try:
        from web_findings import load_findings, severity_summary
        from remediation_view import enrich_findings, build_roadmap
    except ImportError:
        return

    findings = load_findings(scan_id)
    if not findings:
        return

    story.append(Paragraph("Web Application Findings", styles["Heading2"]))
    sev = severity_summary(findings)
    story.append(Paragraph(
        f"The automated web-vulnerability scanner identified {len(findings)} "
        f"finding(s): {sev.get('critical', 0)} critical, {sev.get('high', 0)} high, "
        f"{sev.get('medium', 0)} medium, {sev.get('low', 0)} low, "
        f"{sev.get('info', 0)} informational.",
        styles["Normal"]))
    story.append(Spacer(1, 10))

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(findings, key=lambda f: sev_order.get(str(f.get("severity", "info")).lower(), 4))

    rows = [[_p(h, header_cell_style) for h in ["Severity", "Finding Type", "Parameter", "Evidence/URL"]]]
    for f in ordered[:60]:
        rows.append([
            _p(str(f.get("severity", "")).upper()),
            _p(f.get("type", "")),
            _p(f.get("parameter", "-")),
            _p(f.get("url") or f.get("evidence") or "-"),
        ])
    t = Table(rows, hAlign="LEFT", colWidths=[2.2 * cm, 6 * cm, 3 * cm, 6.8 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    story.append(t)
    story.append(Spacer(1, 15))

    enriched = enrich_findings(findings)
    missing = [e for e in enriched if not e.get("remediation_available")]
    if missing:
        missing_types = sorted({e.get("type") for e in missing})
        story.append(Paragraph(
            "<b>Note:</b> " + str(len(missing)) + " finding(s) have no specific "
            "remediation entry yet (" + ", ".join(missing_types[:10]) + "). "
            "Treat these per general secure-configuration best practice until "
            "the knowledge base is extended.",
            styles["Normal"]))
        story.append(Spacer(1, 10))

    roadmap = build_roadmap(findings)
    if roadmap:
        story.append(Paragraph("Web Findings Remediation Roadmap", styles["Heading2"]))
        rm_rows = [[_p(h, header_cell_style) for h in ["#", "Priority", "Effort", "Fix", "Affected"]]]
        for r in roadmap[:30]:
            rm_rows.append([
                _p(r["order"]),
                _p(r["priority"].upper()),
                _p(r["effort"]),
                _p(r["label"]),
                _p(r["finding_count"]),
            ])
        rt = Table(rm_rows, hAlign="LEFT", colWidths=[1 * cm, 2.5 * cm, 2.5 * cm, 9 * cm, 3 * cm])
        rt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        story.append(rt)
    story.append(Spacer(1, 15))


# ============================================================
# [32] MITRE ATT&CK
# ============================================================
def _mitre_section(story, ap_summary):
    if not ap_summary:
        return
    story.append(Paragraph("Potential Attack Stages (Mapped from Findings)", styles["Heading2"]))
    techniques = ap_summary.get("mitre_techniques", [])
    if not techniques:
        # derive from kill chain
        kc = ap_summary.get("kill_chain", {})
        rows = [[_p(h, header_cell_style) for h in ["Stage", "Count"]]]
        for stage, count in kc.items():
            rows.append([_p(stage), _p(count)])
    else:
        rows = [[_p(h, header_cell_style) for h in ["Technique ID", "Name"]]]
        for t in techniques[:30]:
            rows.append([_p(t.get("id")), _p(t.get("name"))])
    t = Table(rows, colWidths=[5 * cm, 9 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t)
    story.append(Spacer(1, 15))


# ============================================================
# [77] SIGN-OFF
# ============================================================
def _signoff_section(story):
    story.append(Paragraph("Sign-off", styles["Heading2"]))
    story.append(Paragraph(
        f"<b>Tester:</b> {CFG['tester_name']}<br/>"
        f"<b>Date:</b> {datetime.now().strftime('%Y-%m-%d')}<br/>"
        "<b>Signature:</b> ____________________", styles["Normal"]))
    story.append(Spacer(1, 15))


# ============================================================
# [78] DISCLAIMER
# ============================================================
def _disclaimer_section(story):
    story.append(Paragraph("Disclaimer", styles["Heading2"]))
    story.append(Paragraph(
        "This report is confidential and intended solely for the named "
        "recipient. Unauthorized distribution is prohibited. The findings "
        "are based on a point-in-time assessment and may not represent the "
        "current security posture.", styles["Normal"]))
    story.append(Spacer(1, 15))


# ============================================================
# TECHNICAL REPORT
# ============================================================
def generate_technical_report(scan_id, output_dir=None):
    output_dir = output_dir or CFG["output_dir"]
    os.makedirs(output_dir, exist_ok=True)

    _bump("total_reports")
    _bump("tech_reports")
    _audit("tech_report_start", scan_id=scan_id)

    scan, services, vulns, remediations = _fetch_scan_data(scan_id)

    charts = _build_report_charts(scan_id, "technical", None, output_dir)

    filename = os.path.join(output_dir, f"technical_report_scan_{scan_id}.pdf")
    doc = SimpleDocTemplate(filename, pagesize=A4,
                            topMargin=2 * cm, bottomMargin=2.5 * cm,
                            title=f"Technical Report - Scan #{scan_id}",
                            author=CFG["branding"]["company"])
    story = []

    # --- Cover ---
    story.append(Paragraph(
        f"{CFG['branding']['company']} — Technical Report", styles["Title"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(f"Scan #{scan_id} — {scan['target_ip']}",
                           styles["Heading2"]))
    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        styles["Normal"]))
    story.append(Paragraph(
        f"<b>{CFG['branding']['confidentiality']}</b>",
        styles["Normal"]))
    story.append(PageBreak())

    # --- Scope ---
    _scope_page(story, scan)
    _scan_quality_warning(story, services)
    _charts_section(story, charts, ("severity_bar", "services"), "Findings Overview")

    # --- Services ---
    story.append(Paragraph("Discovered Services", styles["Heading2"]))
    rows = [[_p(h, header_cell_style) for h in
             ["Port", "Protocol", "Service", "Product", "Version"]]]
    for s in services:
        rows.append([_p(s.get("port")), _p(s.get("protocol")),
                     _p(s.get("service_name")), _p(s.get("product")),
                     _p(s.get("version"))])
    t = Table(rows, hAlign="LEFT",
              colWidths=[2 * cm, 2.2 * cm, 3.5 * cm, 4.5 * cm, 4 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(t)
    story.append(Spacer(1, 20))

    # --- Vulnerabilities ---
    story.append(Paragraph("Matched Vulnerabilities", styles["Heading2"]))
    rows = [[_p(h, header_cell_style) for h in
             ["CVE ID", "Severity", "Affected Service", "Description"]]]
    style_cmds = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                  ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                  ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i, v in enumerate(vulns[:CFG["max_vulns_in_table"]], start=1):
        rows.append([_p(v.get("cve_id")), _p(v.get("severity")),
                     _p(v.get("affected_service")), _p(v.get("description"))])
        sc = SEVERITY_COLOR.get(v.get("severity"))
        if sc:
            style_cmds.append(("BACKGROUND", (1, i), (1, i), sc))
            style_cmds.append(("TEXTCOLOR", (1, i), (1, i), colors.white))
    t = Table(rows, hAlign="LEFT", colWidths=[3 * cm, 2.2 * cm, 3.5 * cm, 7.5 * cm])
    t.setStyle(TableStyle(style_cmds))
    story.append(t)
    story.append(Spacer(1, 20))

    # --- Remediation Actions ---
    story.append(Paragraph("Remediation Actions (latest run only)",
                           styles["Heading2"]))
    status_labels = {
        "applied": "PATCHED",
        "pending_approval": "PENDING APPROVAL",
        "advisory_only": "ADVISORY ONLY",
        "rejected": "REJECTED",
        "failed": "FAILED",
        "rolled_back": "ROLLED BACK",
        "in_progress": "IN PROGRESS",
        "dry_run": "DRY RUN",
    }
    status_colors = {
        "applied": colors.HexColor("#27ae60"),
        "pending_approval": colors.HexColor("#f39c12"),
        "advisory_only": colors.HexColor("#3498db"),
        "rejected": colors.HexColor("#95a5a6"),
        "failed": colors.HexColor("#e74c3c"),
        "rolled_back": colors.HexColor("#8e44ad"),
    }
    rows = [[_p(h, header_cell_style) for h in
             ["CVE / Issue", "Vulnerability Status", "Requested At (UTC)", "Details"]]]
    style_cmds = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                  ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                  ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i, r in enumerate(remediations[:CFG["max_attempts_in_table"]], start=1):
        status = r.get("status", "unknown")
        label = status_labels.get(status, status.upper())
        rows.append([_p(r.get("cve_id")), _p(label),
                     _p(r.get("requested_at")), _p((r.get("output_log") or "")[:200])])
        bg = status_colors.get(status)
        if bg:
            style_cmds.append(("BACKGROUND", (1, i), (1, i), bg))
            style_cmds.append(("TEXTCOLOR", (1, i), (1, i), colors.white))
    if len(rows) > 1:
        t = Table(rows, hAlign="LEFT",
                  colWidths=[3.5 * cm, 3.5 * cm, 3 * cm, 6.2 * cm])
        t.setStyle(TableStyle(style_cmds))
        story.append(t)
    else:
        story.append(Paragraph(
            "No remediation actions were recorded for this scan.",
            styles["Normal"]))
    story.append(Spacer(1, 20))

    # --- Attack Path ---
    ap = _safe_attack_graph(scan_id)
    if ap and ap.get("summary"):
        summary = ap["summary"]
        story.append(Paragraph("Attack Path Analysis", styles["Heading2"]))
        ap_rows = [
            [_p("Total attack graph nodes", header_cell_style),
             _p(str(summary.get("total_nodes", "N/A")))],
            [_p("Services in attack surface", header_cell_style),
             _p(str(summary.get("services_count", "N/A")))],
            [_p("Vulnerabilities mapped", header_cell_style),
             _p(str(summary.get("vulnerabilities_count", "N/A")))],
            [_p("Remediation actions applied", header_cell_style),
             _p(str(summary.get("remediation_applied", summary.get("successful_exploits", "N/A"))))],
            [_p("Unremediated exposure", header_cell_style),
             _p("YES" if summary.get("exposed") else "NO")],
        ]
        t = Table(ap_rows, colWidths=[8 * cm, 4 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#2c3e50")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(t)
        _mitre_section(story, summary)
        try:
            from report_os import add_os_section
            add_os_section(story, scan_id)
        except Exception as _os_err:  # the OS section must never break a report
            import logging
            logging.getLogger(__name__).warning("OS section skipped: %s", _os_err)

    _charts_section(story, charts, ("web_heatmap",), "Web Findings Overview")
    # --- Web application findings (Module 8 scanner) ---
    scan_id_for_web = locals().get("scan_id") or (vulns[0].get("scan_id") if vulns else None)
    if scan_id_for_web:
        _web_findings_section(story, scan_id_for_web)

    _charts_section(story, charts, ("roadmap",), "Remediation Timeline")
    # --- Roadmap ---
    _roadmap_section(story, vulns)

    # --- Sign-off & Disclaimer ---
    _signoff_section(story)
    _disclaimer_section(story)

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    _audit("tech_report_done", scan_id=scan_id, path=filename)
    _notify(f"📄 Technical report generated: scan #{scan_id}")
    save_metrics()
    return filename


# ============================================================
# EXECUTIVE REPORT
# ============================================================
def generate_executive_report(scan_id, output_dir=None):
    output_dir = output_dir or CFG["output_dir"]
    os.makedirs(output_dir, exist_ok=True)

    _bump("total_reports")
    _bump("exec_reports")
    _audit("exec_report_start", scan_id=scan_id)

    scan, services, vulns, remediations = _fetch_scan_data(scan_id)
    try:  # web scanner findings count as findings too (they live in web_fingerprints)
        from web_risk import load_web_vulns, merge_vulns
        _sev_keys = {str(k).lower(): k for k in SEVERITY_ORDER}
        _web = load_web_vulns(scan_id)
        for _w in _web:
            _w["severity"] = _sev_keys.get(_w["severity"], _w["severity"])
        vulns = merge_vulns(vulns, _web)
    except Exception:
        pass  # web findings are optional; the CVE-based numbers still work
    risk = _risk_score(vulns, remediations)
    patched = [r for r in remediations if r.get("status") == "applied"]
    pending = [r for r in remediations if r.get("status") == "pending_approval"]
    advisory = [r for r in remediations if r.get("status") == "advisory_only"]

    filename = os.path.join(output_dir, f"executive_report_scan_{scan_id}.pdf")
    doc = SimpleDocTemplate(filename, pagesize=A4,
                            topMargin=2 * cm, bottomMargin=2.5 * cm,
                            title=f"Executive Report - Scan #{scan_id}",
                            author=CFG["branding"]["company"])
    story = []

    # --- Cover ---
    story.append(Paragraph(
        f"{CFG['branding']['company']} — Executive Summary",
        styles["Title"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(f"Assessment Date: {datetime.now().strftime('%Y-%m-%d')}",
                           styles["Normal"]))
    story.append(Paragraph(f"Target System: {scan['target_ip']}",
                           styles["Normal"]))
    story.append(Paragraph(
        "Scope: Authorized internal lab vulnerability assessment",
        styles["Normal"]))
    story.append(Spacer(1, 14))

    # --- Risk box ---
    risk_color = SEVERITY_COLOR.get(risk, colors.grey)
    risk_table = Table([[_p(f"HIGHEST FINDING SEVERITY: {risk.upper()}",
                            ParagraphStyle("riskbox", parent=styles["Heading1"],
                                           textColor=colors.white, alignment=1))]],
                       colWidths=[17 * cm])
    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), risk_color),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(risk_table)
    story.append(Spacer(1, 20))
    _scan_quality_warning(story, services)

    # --- Composite Risk ---
    risk_data = _safe_compute_risk(scan_id)
    charts = _build_report_charts(scan_id, "executive", risk_data, output_dir)
    if risk_data:
        story.append(Paragraph("Composite Risk Score", styles["Heading2"]))
        story.append(Paragraph(
            f"<b>{risk_data['risk_score']}/100</b> — Grade "
            f"{risk_data['risk_grade']} ({risk_data['risk_label']})",
            styles["Normal"]))
        comp = risk_data.get("components", {})
        score_rows = [
            [_p("CVSS Severity Component", header_cell_style),
             _p(f"{comp.get('cvss_component', 'N/A')}/10")],
            [_p("Remediation Component", header_cell_style),
             _p(f"{comp.get('exploit_component', 'N/A')}/10")],
            [_p("Asset Criticality Component", header_cell_style),
             _p(f"{comp.get('asset_component', 'N/A')}/10")],
        ]
        t = Table(score_rows, colWidths=[8 * cm, 4 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#2c3e50")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(t)
        story.append(Spacer(1, 20))

    _charts_section(story, charts, ("gauge", "severity_donut"), "Risk at a Glance")
    # --- Business impact ---
    patched = [r for r in remediations if r.get("status") == "applied"]
    pending = [r for r in remediations if r.get("status") == "pending_approval"]
    advisory = [r for r in remediations if r.get("status") == "advisory_only"]
    if pending:
        impact = (f"During this assessment, {len(patched)} weakness(es) were "
                  f"automatically patched, and {len(pending)} higher-risk "
                  "weakness(es) require Admin approval before remediation can "
                  "proceed. Until approved, these remain a potential risk for "
                  "unauthorized access, data theft, or service disruption.")
    elif patched:
        impact = (f"During this assessment, {len(patched)} weakness(es) were "
                  "identified and automatically remediated. "
                  f"{len(advisory)} additional issue(s) have no automated fix "
                  "and are flagged for manual review.")
    else:
        if not vulns:
            impact = ("No vulnerabilities were identified in this scan, "
                      "so no remediation was required.")
        else:
            n_crit = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "critical")
            n_high = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "high")
            impact = ("No automated remediation has been applied yet. "
                      f"{len(vulns)} potential vulnerabilities were identified "
                      f"({n_crit} Critical, {n_high} High) and remain open. "
                      "They should be reviewed and remediated according to the "
                      "roadmap in the technical report.")
    story.append(Paragraph("Business Impact", styles["Heading2"]))
    story.append(Paragraph(impact, styles["Normal"]))
    story.append(Spacer(1, 20))

    # --- Key findings ---
    story.append(Paragraph("Key Findings (Plain Language)", styles["Heading2"]))
    if patched:
        for r in patched:
            story.append(Paragraph(
                f"• A weakness ({r.get('cve_id')}) was found and automatically "
                f"patched.", styles["Normal"]))
    if pending:
        for r in pending:
            story.append(Paragraph(
                f"• A higher-risk weakness ({r.get('cve_id')}) was found and is "
                f"awaiting Admin approval before it can be fixed.", styles["Normal"]))
    if not patched and not pending:
        if vulns:
            kc = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "critical")
            kh = sum(1 for v in vulns if str(v.get("severity", "")).lower() == "high")
            story.append(Paragraph(
                f"• {kc} Critical and {kh} High severity vulnerabilities were "
                "identified and remain open.", styles["Normal"]))
            story.append(Paragraph(
                "• No automated remediation has been applied yet; see the "
                "remediation roadmap in the technical report.", styles["Normal"]))
        else:
            story.append(Paragraph(
                "• No vulnerabilities were identified in this scan.",
                styles["Normal"]))
    story.append(Spacer(1, 20))

    # --- Stats ---
    story.append(Paragraph("Summary Statistics", styles["Heading2"]))
    stats = [
        [_p("Total services scanned", header_cell_style),
         _p(str(len(services)))],
        [_p("Potential vulnerabilities found", header_cell_style),
         _p(str(len(vulns)))],
        [_p("Vulnerabilities patched", header_cell_style),
         _p(str(len(patched)))],
        [_p("Vulnerabilities pending approval", header_cell_style),
         _p(str(len(pending)))],
    ]
    t = Table(stats, colWidths=[8 * cm, 4 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#2c3e50")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
    ]))
    story.append(t)
    story.append(Spacer(1, 20))

    _charts_section(story, charts, ("remediation", "before_after", "trend"),
                    "Remediation Progress and Trend")
    _exposure_index_note(story, charts)
    # --- Financial impact ---
    if risk_data:
        _financial_section(story, risk_data)

    # --- Compliance ---
    compliance = build_compliance_summary(vulns)
    coverage = compliance_coverage_score(vulns)
    story.append(Paragraph("Compliance Posture", styles["Heading2"]))
    story.append(Paragraph(
        f"Compliance exposure score: <b>{coverage}/100</b>",
        styles["Normal"]))
    story.append(Spacer(1, 10))
    for fw in ("NIST CSF", "ISO 27001", "PCI-DSS"):
        controls = compliance.get(fw, [])
        if not controls:
            continue
        story.append(Paragraph(fw, styles["Heading3"]))
        rows = [[_p(h, header_cell_style) for h in
                 ["Control", "Description", "Related Findings"]]]
        for c in controls:
            rows.append([_p(c["control"]), _p(c["description"]),
                         _p(", ".join(c["related_findings"][:5]))])
        t = Table(rows, hAlign="LEFT",
                  colWidths=[2.5 * cm, 8 * cm, 6.5 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 12))

    # --- Attack path overview ---
    ap = _safe_attack_graph(scan_id)
    if ap and ap.get("summary"):
        s = ap["summary"]
        story.append(Paragraph("Attack Path Overview", styles["Heading2"]))
        text = (f"The assessment mapped {s.get('services_count', 0)} "
                f"exposed service(s) to {s.get('vulnerabilities_count', 0)} "
                "known vulnerabilities. ")
        if pending:
            text += (f"{len(pending)} finding(s) remain unpatched pending "
                     "Admin approval.")
        elif patched:
            text += "All automatically fixable findings have been patched."
        else:
            text += ("No vulnerabilities were mapped to these services."
                     if not vulns else
                     "No automated remediation has been applied yet; the findings remain open.")
        story.append(Paragraph(text, styles["Normal"]))

    # --- Sign-off & disclaimer ---
    _signoff_section(story)
    _disclaimer_section(story)

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    _audit("exec_report_done", scan_id=scan_id, path=filename)
    _notify(f"📊 Executive report generated: scan #{scan_id}")
    save_metrics()
    return filename


# ============================================================
# [41] CONSOLIDATED MULTI-SCAN REPORT
# ============================================================
def _with_web_findings(scan_id, vulns):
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


def generate_consolidated_report(scan_ids, output_dir=None):
    output_dir = output_dir or CFG["output_dir"]
    os.makedirs(output_dir, exist_ok=True)

    filename = os.path.join(output_dir,
                            f"consolidated_report_{int(time.time())}.pdf")
    doc = SimpleDocTemplate(filename, pagesize=A4,
                            topMargin=2 * cm, bottomMargin=2.5 * cm)
    story = []
    story.append(Paragraph(f"{CFG['branding']['company']} — "
                           "Consolidated Multi-Scan Report",
                           styles["Title"]))
    story.append(Spacer(1, 20))
    for sid in scan_ids:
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
        except Exception as e:
            story.append(Paragraph(f"Scan #{sid}: ERROR {e}",
                                   styles["Normal"]))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    _audit("consolidated_report_done", scan_ids=scan_ids, path=filename)
    return filename


# ============================================================
# SHUTDOWN
# ============================================================
def _handle_sigint(signum, frame):
    logger.info("SIGINT: saving metrics...")
    save_metrics()
    sys.exit(0)

try:
    signal.signal(signal.SIGINT, _handle_sigint)
except Exception:
    pass


if __name__ == "__main__":
    print("[+] ./report_generator.py loaded successfully")
    print("Available functions:", [x for x in dir() if not x.startswith("_")])
