"""Writes every chart with sample data to ~/chart_preview for a visual check."""
import os
import chart_data as cd
out = os.path.expanduser("~/chart_preview")
V = [{"id": i, "severity": s, "affected_service": svc} for i, (s, svc) in enumerate([
    ("Critical", "vsftpd 2.3.4"), ("Critical", "Samba smbd 3.0.20"), ("High", "vsftpd 2.3.4"),
    ("High", "Apache httpd 2.2.8"), ("High", "MySQL 5.0.51a"), ("Medium", "Apache httpd 2.2.8"),
    ("Medium", "OpenSSH 4.7p1"), ("Medium", "PostgreSQL 8.3"), ("Low", "OpenSSH 4.7p1"), ("Info", "telnetd")], 1)]
R = [{"id": 1, "vulnerability_id": 1, "status": "applied"}, {"id": 2, "vulnerability_id": 3, "status": "applied"},
     {"id": 3, "vulnerability_id": 4, "status": "pending_approval"}]
W = [{"plugin_name": n, "plugin_result": f"severity={s}"} for n, s in [
    ("SQL injection", "high"), ("Reflected XSS", "medium"), ("JWT weak secret", "critical"),
    ("Missing security header: CSP", "low"), ("Missing security header: HSTS", "low"),
    ("HTTP Verb Tampering", "high"), ("TLS certificate expired", "medium"), ("Outdated PHP version", "medium"),
    ("Debug interface exposed (phpinfo())", "medium"), ("Clickjacking", "medium")]]
for aud in ("executive", "technical"):
    res = cd.build_from_inputs(999, V, R, W, out, aud, trend=[("#1", 85), ("#2", 70), ("#3", 52), ("#4", 38)])
    for k, v in res.items():
        print(f"{aud:10s} {k:15s} {v['path']}\n{'':26s}-> {v['caption']}")
