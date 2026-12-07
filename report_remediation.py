"""Remediation roadmap section for PDF reports (reportlab flowables).

Takes plain finding dicts (type, severity, ...) from any source and builds
a prioritised roadmap table plus per-fix guidance. All text is XML-escaped
because reportlab Paragraph parses inline markup.
"""
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

import remediation_view as rv


def _esc(value):
    return escape(str(value))


def build_roadmap_flowables(findings, styles=None, max_rows=25, detail_rows=10):
    """Return a list of reportlab flowables for the remediation roadmap."""
    ss = styles or getSampleStyleSheet()
    heading = ss["Heading2"]
    body = ss["BodyText"]
    small = ParagraphStyle("rm_small", parent=body, fontSize=8, leading=10)
    small_bold = ParagraphStyle("rm_small_bold", parent=small, fontName="Helvetica-Bold")

    story = [Paragraph("Remediation Roadmap", heading)]
    rows = rv.build_roadmap(findings)
    if not rows:
        story.append(Paragraph("No findings require remediation.", body))
        return story

    story.append(Paragraph(
        "Fixes are grouped so that one change resolves every finding that shares it. "
        "They are ordered by priority, then by lowest effort, so quick wins come first.", body))
    story.append(Spacer(1, 6))

    header = ["#", "Fix", "Findings", "Priority", "Effort", "Quick win"]
    data = [[Paragraph(h, small_bold) for h in header]]
    for r in rows[:max_rows]:
        data.append([
            Paragraph(_esc(r["order"]), small),
            Paragraph(_esc(r["label"]), small),
            Paragraph(_esc(r["finding_count"]), small),
            Paragraph(_esc(r["priority"].capitalize()), small),
            Paragraph(_esc(r["effort"].capitalize()), small),
            Paragraph("Yes" if r["quick_win"] else "-", small),
        ])
    table = Table(data, colWidths=[1 * cm, 7 * cm, 2 * cm, 2.2 * cm, 2 * cm, 2.2 * cm],
                  repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    if len(rows) > max_rows:
        story.append(Paragraph(f"{len(rows) - max_rows} further fix group(s) not shown.", small))
    story.append(Spacer(1, 10))

    story.append(Paragraph("Fix guidance", ss["Heading3"]))
    for r in rows[:detail_rows]:
        story.append(Paragraph(f"<b>{_esc(r['order'])}. {_esc(r['label'])}</b>", body))
        story.append(Paragraph(_esc(r["summary"]), small))
        for i, step in enumerate(r["steps"], 1):
            story.append(Paragraph(f"{i}. {_esc(step)}", small))
        story.append(Spacer(1, 6))
    return story
