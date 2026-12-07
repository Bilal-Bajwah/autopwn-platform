"""Chart windows, gauge text and executive wording stay consistent."""
import os, sys, shutil, tempfile, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("     FAIL:", name)


import report_charts as rc
import chart_data as cd
import report_generator as rg

tmp = tempfile.mkdtemp(prefix="m12d_")
check("label zero", rc._findings_label(0) == "none")
check("label singular", rc._findings_label(1) == "1 finding")
check("label plural", rc._findings_label(7) == "7 findings")
check("gauge decimal", rc._fmt_gauge(57.5) == "57.5")
check("gauge integer", rc._fmt_gauge(58.0) == "58")
check("gauge zero", rc._fmt_gauge(0) == "0")
check("gauge hundred", rc._fmt_gauge(100) == "100")
check("gauge invalid", rc._fmt_gauge(None) == "0")

V = [{"id": i, "severity": s, "affected_service": svc} for i, (s, svc) in enumerate([
    ("Critical", "vsftpd 2.3.4"), ("Critical", "Samba smbd 3.0.20"), ("High", "vsftpd 2.3.4"),
    ("Medium", "Apache httpd 2.2.8"), ("Low", "OpenSSH 4.7p1")], 1)]
W = [{"plugin_name": "Clickjacking", "plugin_result": "severity=medium"}]
out = os.path.join(tmp, "rm.png")
rc.chart_roadmap_timeline(cd.severity_counts(V), out)
check("roadmap chart written", os.path.exists(out) and os.path.getsize(out) > 1000)
out2 = os.path.join(tmp, "rm_empty.png")
rc.chart_roadmap_timeline(cd.severity_counts([]), out2)
check("empty roadmap chart written", os.path.exists(out2))
res = cd.build_from_inputs(999, V, [], W, tmp, "technical")
cap = res["roadmap"]["caption"]
check("roadmap caption uses report windows", "30 days" in cap and "60 days" in cap and "90 days" in cap)
check("old windows gone", "7 days" not in cap and "180" not in cap)

conn = rg._get_connection()
try:
    row = conn.execute("SELECT scan_id, COUNT(*) n FROM vulnerabilities GROUP BY scan_id "
                       "ORDER BY n DESC LIMIT 1").fetchone()
finally:
    conn.close()
if row and shutil.which("pdftotext"):
    sid = row[0]
    scan, services, vulns, rems = rg._fetch_scan_data(sid)
    n_applied = sum(1 for r in rems if r.get("status") == "applied")
    n_pending = sum(1 for r in rems if r.get("status") == "pending_approval")
    n_urgent = sum(1 for v in vulns if str(v.get("severity", "")).lower() in ("critical", "high"))
    rg.generate_executive_report(sid, tmp)
    path = os.path.join(tmp, f"executive_report_scan_{sid}.pdf")
    text = " ".join(subprocess.run(["pdftotext", path, "-"], capture_output=True,
                                   text=True, timeout=120).stdout.split())
    check("banner renamed", "HIGHEST FINDING SEVERITY" in text and "OVERALL RISK LEVEL" not in text)
    check("exposure index explained", "Exposure Index" in text)
    if n_applied == 0 and n_pending == 0 and n_urgent:
        check("no contradictory 'no weaknesses' text",
              "No weaknesses required remediation" not in text
              and "No critical weaknesses required remediation" not in text)
        check("open findings stated", "remain open" in text)
    if n_applied == 0:
        check("no false 'all patched' claim",
              "All automatically fixable findings have been patched" not in text)
else:
    print("     (no scan data or pdftotext missing: PDF text checks skipped)")

cat = cd.categorize_web_type
check("phpinfo is misconfiguration", cat("Debug interface exposed (phpinfo())") == "Security Misconfiguration")
check("TRACE is misconfiguration", cat("HTTP TRACE Method Enabled") == "Security Misconfiguration")
check("rate limiting is insecure design", cat("Missing Rate Limiting") == "Insecure Design")
check("PHP version stays supply chain", cat("Outdated PHP version 5.2.4") == "Software Supply Chain")
check("EOL server stays supply chain", cat("End-of-life web server software (Apache HTTP Server 2.2.8)") == "Software Supply Chain")
check("verb tampering unchanged", cat("HTTP Verb Tampering") == "Broken Access Control")
check("missing header unchanged", cat("Missing security header: x-frame-options") == "Security Misconfiguration")
check("unknown stays Other", cat("Zzz Qqq") == "Other")
check("SSRF is access control", cat("Server-Side Request Forgery (blind, timing-based)") == "Broken Access Control")
check("CSRF is access control", cat("Cross-Site Request Forgery") == "Broken Access Control")

shutil.rmtree(tmp, ignore_errors=True)
print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
