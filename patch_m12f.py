import os, shutil, py_compile, time, sys
os.chdir(os.path.expanduser("~/autopwn-platform"))
ts = time.strftime("%Y%m%d-%H%M%S")
bdir = f"backups/m12f-{ts}"
src = open("report_generator.py", encoding="utf-8").read()
if "_scan_quality_warning" in src:
    print("already patched"); sys.exit(0)

HELPER = r'''def _scan_quality(services):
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


'''
items = [
    ("helper", "def _roadmap_section(story, vulns):\n", HELPER + "def _roadmap_section(story, vulns):\n"),
    ("exec call", "    story.append(risk_table)\n    story.append(Spacer(1, 20))\n",
     "    story.append(risk_table)\n    story.append(Spacer(1, 20))\n    _scan_quality_warning(story, services)\n"),
    ("tech call", "    _scope_page(story, scan)\n",
     "    _scope_page(story, scan)\n    _scan_quality_warning(story, services)\n"),
    ("attack path text",
     '            text += "No automated remediation has been applied yet; the findings remain open."\n',
     '            text += ("No vulnerabilities were mapped to these services."\n'
     '                     if not vulns else\n'
     '                     "No automated remediation has been applied yet; the findings remain open.")\n'),
]
for name, a, _ in items:
    n = src.count(a)
    if n != 1:
        print(f"ABORT: anchor '{name}' found {n} times (need 1). Nothing written."); sys.exit(1)
new = src
for _, a, b in items:
    new = new.replace(a, b, 1)
os.makedirs(bdir, exist_ok=True)
shutil.copy("report_generator.py", os.path.join(bdir, "report_generator.py"))
open("report_generator.py", "w", encoding="utf-8").write(new)
try:
    py_compile.compile("report_generator.py", doraise=True)
except Exception as exc:
    shutil.copy(os.path.join(bdir, "report_generator.py"), "report_generator.py")
    print("COMPILE FAILED -> restored:", exc); sys.exit(1)
print(f"m12f applied OK (backup: {bdir})")
