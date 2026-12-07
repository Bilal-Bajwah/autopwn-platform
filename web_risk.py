"""Bridge between web scanner findings and the risk engine / reports.

The recon pipeline stores web scanner findings in web_fingerprints, not in the
vulnerabilities table. Risk scoring and report banners must count them as well,
otherwise a target with critical web findings can show Grade A.
"""
import re

COUNTED = ("critical", "high", "medium", "low")
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _sev(value):
    s = str(value or "").strip().lower()
    return {"informational": "info", "moderate": "medium", "important": "high"}.get(s, s)


def load_web_vulns(scan_id, db_path=None):
    """Web findings of a scan as vulnerabilities-table-shaped dicts.

    Info-level and unrated findings are skipped. Never raises: on any error
    it returns an empty list so scoring falls back to the old behaviour.
    """
    try:
        from web_findings import load_findings
        found = load_findings(scan_id, db_path) or []
    except Exception:
        return []
    out = []
    for f in found:
        sev = _sev(f.get("severity"))
        if sev not in COUNTED:
            continue
        ftype = str(f.get("type") or "").strip()
        m = CVE_RE.search(ftype)
        out.append({
            "id": None, "scan_id": scan_id, "service_id": None,
            "cve_id": m.group(0).upper() if m else "",
            "description": ftype, "type": ftype, "severity": sev,
            "port": f.get("port"), "source": "web",
        })
    return out


def merge_vulns(vulns, web_vulns):
    """vulns + web_vulns, skipping web rows whose CVE is already in vulns or repeated."""
    merged = list(vulns or [])
    known = {str(v.get("cve_id") or "").upper() for v in merged if v.get("cve_id")}
    seen = set()
    for w in web_vulns or []:
        cve = w.get("cve_id")
        if cve and cve in known:
            continue
        key = (w.get("type"), w.get("port"))
        if key in seen:
            continue
        seen.add(key)
        merged.append(w)
    return merged


def highest_severity(items):
    """Highest severity among items (lower-case) or None when there is none."""
    sevs = [_sev(v.get("severity")) for v in items or []]
    sevs = [s for s in sevs if s in ORDER]
    return min(sevs, key=ORDER.get) if sevs else None


def severity_counts(items):
    """{'critical': n, ...} for counted severities that actually occur."""
    out = {}
    for v in items or []:
        s = _sev(v.get("severity"))
        if s in COUNTED:
            out[s] = out.get(s, 0) + 1
    return out


def db_path_of(conn):
    """File path of the main database behind an open sqlite3 connection (None for :memory:)."""
    try:
        for row in conn.execute("PRAGMA database_list").fetchall():
            if row[1] == "main" and row[2]:
                return row[2]
    except Exception:
        pass
    return None
