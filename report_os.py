"""Operating-system section for the technical report.

The recon pipeline stores the Nmap OS fingerprint as one web_fingerprints row
(plugin_name = 'OS Detection', plugin_result = '<os> (<pct>%), ... (<running>)').
This module turns that row into a small, self-contained table for the PDF.
"""
import os
import re
import sqlite3
from xml.sax.saxutils import escape

DEFAULT_DB = os.path.expanduser("~/autopwn-platform/database/autopwn.db")
MAX_ROWS = 5


def parse_os_detection(text):
    """Return ([(os_name, confidence_or_None), ...], running) from the stored string."""
    text = (text or "").strip()
    running = ""
    m = re.match(r"^(?P<os>.*) \((?P<run>[^()]*)\)$", text)
    if m and "%" not in m.group("run"):
        text, running = m.group("os"), m.group("run").strip()
    matches = [(a.strip(), int(b))
               for a, b in re.findall(r"(.+?) \((\d{1,3})%\)(?:, |$)", text)]
    if not matches and text:
        matches = [(text, None)]
    if running.lower() in ("n/a", "none"):
        running = ""
    return matches, running


def load_os_detection(scan_id, db_path=None):
    """Latest stored OS Detection string for a scan, or None."""
    path = db_path or os.environ.get("AUTOPWN_DB_PATH") or DEFAULT_DB
    if not os.path.exists(path):
        return None
    conn = sqlite3.connect(path)
    try:
        row = conn.execute(
            "SELECT plugin_result FROM web_fingerprints "
            "WHERE scan_id = ? AND plugin_name = 'OS Detection' "
            "ORDER BY id DESC LIMIT 1", (scan_id,)).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    return row[0] if row and row[0] else None


def add_os_section(story, scan_id, db_path=None):
    """Append the OS detection section to a reportlab story list."""
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Operating System Detection", styles["Heading2"]))

    matches, running = parse_os_detection(load_os_detection(scan_id, db_path))
    if not matches:
        story.append(Paragraph(
            "OS detection did not return a result for this scan. Nmap needs raw-socket "
            "privileges and at least one open and one closed port to fingerprint a host, "
            "and the step can be switched off with AUTOPWN_SKIP_OS.", body))
        return

    best, conf = matches[0]
    lead = "Most likely operating system: <b>%s</b>" % escape(best)
    if conf is not None:
        lead += " (%d%% confidence)" % conf
    lead += "."
    if running:
        lead += " Nmap family classification: %s." % escape(running)
    story.append(Paragraph(lead, body))
    story.append(Spacer(1, 3 * mm))

    rows = [["#", "Detected operating system", "Confidence"]]
    for i, (name, pct) in enumerate(matches[:MAX_ROWS], 1):
        rows.append([str(i), Paragraph(escape(name), body),
                     "%d%%" % pct if pct is not None else "n/a"])
    table = Table(rows, colWidths=[12 * mm, 120 * mm, 28 * mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2d3d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f4f7")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(
        "<i>OS fingerprinting is probabilistic (Nmap TCP/IP stack analysis). "
        "Treat it as an indication and confirm critical assets manually.</i>", body))
