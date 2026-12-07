"""Latest scan ki sehat check: services pehchane gaye? vulnerabilities, reports, charts."""
import collections, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import report_generator as rg
from web_findings import load_findings

conn = rg._get_connection()
row = conn.execute("SELECT id, target_ip FROM scans ORDER BY id DESC LIMIT 1").fetchone()
conn.close()
sid, ip = row[0], row[1]
scan, services, vulns, rems = rg._fetch_scan_data(sid)
q = rg._scan_quality(services)
names = collections.Counter(str(s.get("service_name") or "") for s in services)
sev = collections.Counter(str(v.get("severity") or "").lower() for v in vulns)

print(f"scan #{sid} target {ip}")
print(f"services: {len(services)} | unidentified (tcpwrapped/unknown): {q['bad']} | degraded: {q['degraded']}")
print("top services:", ", ".join(f"{n}={c}" for n, c in names.most_common(8)))
print(f"vulnerabilities: {len(vulns)} {dict(sev)}")
print("web findings:", len(load_findings(sid)))

def pdf_info(path):
    pages = subprocess.run(["pdfinfo", path], capture_output=True, text=True).stdout
    pages = next((l.split()[-1] for l in pages.splitlines() if l.startswith("Pages")), "?")
    imgs = max(0, len(subprocess.run(["pdfimages", "-list", path], capture_output=True,
                                     text=True).stdout.splitlines()) - 2)
    text = subprocess.run(["pdftotext", "-layout", path, "-"], capture_output=True, text=True).stdout
    return pages, imgs, text

for label, fn in (("executive", rg.generate_executive_report), ("technical", rg.generate_technical_report)):
    path = fn(sid)
    pages, imgs, text = pdf_info(path)
    print(f"{label}: {path} | {os.path.getsize(path)//1024} KB | pages {pages} | images {imgs} "
          f"| quality-warning: {'SCAN QUALITY WARNING' in text}")
