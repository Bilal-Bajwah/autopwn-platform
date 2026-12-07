"""
chart_data.py - turns scan data into chart inputs, builds the chart set for a
report and writes one-line takeaways. Pure functions except collect_inputs()
and trend_points(), which read the database through report_generator.
"""
import logging
import os
import re
from collections import Counter

import report_charts as rc

log = logging.getLogger("autopwn.chart_data")

FIXED_STATES = {"applied", "fixed", "success", "succeeded", "completed",
                "verified", "remediated"}
PENDING_STATES = {"pending", "pending_approval", "approved", "in_progress",
                  "queued", "running"}
OPEN_STATES = {"failed", "rejected", "rolled_back", "rollback", "error",
               "declined"}

WEB_CATEGORY_RULES = [
    ("Cryptographic Failures", ["tls", "ssl", "hsts", "certificate", "cipher",
                                "cookie", "weak session token", "key material",
                                "password hashing", "transport",
                                "not redirected to https", "mixed content"]),
    ("Authentication Failures", ["jwt", "authentication", "password", "session",
                                 "mfa", "otp", "brute", "credential",
                                 "enumeration", "oauth", "login"]),
    ("Injection", ["sql", "nosql", "xss", "cross-site scripting", "ssti",
                   "template injection", "ldap", "xxe", "xpath", "crlf",
                   "command injection", "host header", "injection",
                   "prototype pollution"]),
    ("Broken Access Control", ["idor", "access control", "mass assignment",
                               "verb tampering", "function-level",
                               "function level", "ssrf", "open redirect",
                               "path traversal", "directory traversal",
                               "cache deception", "price", "workflow",
                               "local file inclusion", "(lfi)"]),
    ("Software Supply Chain", ["outdated", "vulnerable js", "version", "cms",
                               "dependency", "typosquat", "end-of-life",
                               "manifest", "php", "library", "vulners", "cve-",
                               "smb-vuln", "backdoor"]),
    ("Exceptional Conditions", ["error", "exception", "stack trace", "crash",
                                "denial", "dos", "malformed", "race condition"]),
    ("Security Misconfiguration", ["header", "cors", "debug", "misconfig",
                                   "exposed", "exposure", "clickjacking",
                                   "listing", "sensitive file", "docker",
                                   "cloud storage", "api versioning", "waf",
                                   "zone transfer", "takeover", "graphql",
                                   "banner", "cache poisoning", "smuggling",
                                   "cross-domain policy"]),
    ("Software or Data Integrity Failures", ["subresource integrity", "deserialization",
                                              "serialized object"]),
]
WEB_CATEGORY_OTHER = "Other"


# ------------------------------------------------------------- basic counts
def _fmt_score(score):
    """57.5 -> '57.5', 71.0 -> '71' so captions match the report figure."""
    try:
        f = float(score)
    except (TypeError, ValueError):
        return "N/A"
    return str(int(f)) if f == int(f) else f"{f:.1f}"


def severity_counts(vulns):
    c = {s: 0 for s in rc.SEV_ORDER}
    for v in vulns or []:
        c[rc.normalize_severity(v.get("severity"))] += 1
    return c


def remediation_bucket(status):
    s = str(status or "").strip().lower()
    if s in FIXED_STATES:
        return "Fixed"
    if s in PENDING_STATES:
        return "Pending"
    if s in OPEN_STATES or not s:
        return "Open"
    return "Other"


def _latest_bucket_by_vuln(remediations):
    latest = {}
    for r in remediations or []:
        vid = r.get("vulnerability_id")
        if vid is None:
            continue
        rid = r.get("id") or 0
        if vid not in latest or rid >= latest[vid][0]:
            latest[vid] = (rid, remediation_bucket(r.get("status")))
    return {vid: b for vid, (_, b) in latest.items()}


def remediation_status_counts(vulns, remediations):
    out = {k: 0 for k in rc.STATUS_ORDER}
    if not vulns:
        for r in remediations or []:
            out[remediation_bucket(r.get("status"))] += 1
        return out
    latest = _latest_bucket_by_vuln(remediations)
    for v in vulns:
        out[latest.get(v.get("id"), "Open")] += 1
    return out


def before_after_index(vulns, remediations):
    latest = _latest_bucket_by_vuln(remediations)
    before = rc.exposure_index(severity_counts(vulns))
    still = [v for v in (vulns or []) if latest.get(v.get("id")) != "Fixed"]
    after = rc.exposure_index(severity_counts(still))
    return before, after


_SERVICE_SEVERITY_WEIGHT = {"critical": 1000, "high": 100, "medium": 10,
                            "low": 1, "info": 0}


def top_services(vulns, n=8):
    """Rank services by finding count; ties are broken by severity weight
    (a service with Critical findings outranks one with only Medium), then
    by name so the order is always deterministic."""
    cnt = Counter()
    weight = Counter()
    for v in vulns or []:
        name = str(v.get("affected_service") or "").strip()
        if not name or name.upper() == "N/A":
            name = "Unmapped service"
        cnt[name] += 1
        sev = str(v.get("severity") or "").strip().lower()
        weight[name] += _SERVICE_SEVERITY_WEIGHT.get(sev, 0)
    ranked = sorted(cnt.items(), key=lambda kv: (-kv[1], -weight[kv[0]], kv[0]))
    return ranked[:n]


# -------------------------------------------------------------- web findings
def parse_web_finding(plugin_name, plugin_result):
    m = re.search(r"severity=([A-Za-z]+)", str(plugin_result or ""))
    return str(plugin_name or "").strip(), rc.normalize_severity(m.group(1) if m else "")


# Checked BEFORE WEB_CATEGORY_RULES (first match wins), so specific
# findings are not captured by a broader keyword such as "php".
WEB_PRIORITY_RULES = [
    ("Security Misconfiguration",
     ["debug interface", "phpinfo", "trace method", "http trace"]),
    ("Insecure Design", ["rate limit", "captcha", "bot protection"]),
    ("Broken Access Control", ["request forgery"]),
]


def categorize_web_type(name):
    low = str(name or "").lower()
    for cat, words in WEB_PRIORITY_RULES:
        if any(w in low for w in words):
            return cat
    for cat, words in WEB_CATEGORY_RULES:
        if any(w in low for w in words):
            return cat
    return WEB_CATEGORY_OTHER


def web_severity_matrix(web_rows):
    """-> (category labels sorted by total, matrix rows aligned to SEV_ORDER)"""
    table = {}
    for r in web_rows or []:
        if "severity=" not in str(r.get("plugin_result") or ""):
            continue
        name, sev = parse_web_finding(r.get("plugin_name"), r.get("plugin_result"))
        cat = categorize_web_type(name)
        table.setdefault(cat, {s: 0 for s in rc.SEV_ORDER})[sev] += 1
    cats = sorted(table, key=lambda c: (-sum(table[c].values()), c))
    matrix = [[table[c][s] for s in rc.SEV_ORDER] for c in cats]
    return cats, matrix


def web_category_totals(web_rows):
    cats, matrix = web_severity_matrix(web_rows)
    return [(c, sum(row)) for c, row in zip(cats, matrix)]


# ---------------------------------------------------------------- takeaways
def takeaway_severity(counts):
    c = rc._merge_counts(counts)
    total = sum(c.values())
    if total == 0:
        return "No findings were recorded for this scan."
    top = max(rc.SEV_ORDER, key=lambda k: (c[k], -rc.SEV_ORDER.index(k)))
    urgent = c["Critical"] + c["High"]
    pct = round(100.0 * c[top] / total)
    tail = (f"{urgent} Critical/High finding(s) need priority attention."
            if urgent else "No Critical or High findings were recorded.")
    return f"{pct}% of the {total} findings are {top} severity. {tail}"


def takeaway_remediation(status):
    total = sum(status.values())
    if total == 0:
        return "There are no findings to remediate."
    fixed = status.get("Fixed", 0)
    pct = round(100.0 * fixed / total)
    open_n = status.get("Open", 0)
    pend_n = status.get("Pending", 0)
    return (f"{fixed} of {total} findings ({pct}%) are remediated; "
            f"{open_n} {'remains' if open_n == 1 else 'remain'} open and "
            f"{pend_n} {'awaits' if pend_n == 1 else 'await'} approval.")


def takeaway_before_after(before, after):
    if before <= 0:
        return "No measurable exposure was found."
    if after >= before:
        return "No exposure reduction yet; approved fixes still need to be applied."
    red = round(100.0 * (before - after) / before)
    return f"Applied fixes reduced the exposure index from {before} to {after} (-{red}%)."


def takeaway_services(items):
    if not items:
        return "No service-level findings were recorded."
    name, n = items[0]
    return f"{name} carries the most findings ({n})."


def takeaway_web(cat_totals):
    if not cat_totals:
        return "No web application findings were recorded."
    name, n = cat_totals[0]
    total = sum(v for _, v in cat_totals)
    return f"{name} is the largest web risk area ({n} of {total} web findings)."


def takeaway_trend(points):
    if len(points) < 2:
        return "At least two scans of the same target are needed for a trend."
    first, last = points[0][1], points[-1][1]
    if last < first:
        return f"Exposure improved from {first:.0f} to {last:.0f} across {len(points)} scans."
    if last > first:
        return f"Exposure increased from {first:.0f} to {last:.0f} across {len(points)} scans."
    return f"Exposure is unchanged at {last:.0f} across {len(points)} scans."


# ----------------------------------------------------------------- database
def _web_rows_from_report_findings(scan_id, fallback):
    """Charts must use the same de-duplicated findings as the PDF table
    (web_findings.load_findings), otherwise the numbers disagree."""
    try:
        from web_findings import load_findings
        found = load_findings(scan_id)
    except Exception:
        return fallback
    rows = []
    for f in found or []:
        name = next((str(f[k]) for k in ("finding_type", "type", "plugin_name", "name", "title")
                     if f.get(k)), None)
        if not name:
            print("WARNING: finding type key not recognised, using raw rows. Keys:", sorted(f))
            return fallback
        rows.append({"plugin_name": name,
                     "plugin_result": "severity=%s" % (f.get("severity") or "info")})
    return rows


def collect_inputs(scan_id):
    import report_generator as rg
    scan, services, vulns, rems = rg._fetch_scan_data(scan_id)
    web = []
    conn = rg._get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT plugin_name, plugin_result FROM web_fingerprints "
                    "WHERE scan_id = ?", (scan_id,))
        cols = [d[0] for d in cur.description]
        web = [dict(zip(cols, r)) for r in cur.fetchall()
               if "severity=" in str(r[1] or "")]
    except Exception:
        web = []
    finally:
        conn.close()
    web = _web_rows_from_report_findings(scan_id, web)
    return scan, services, vulns, rems, web


def _scan_is_degraded(cur, scan_id):
    """True when most services of a scan were not identified (tcpwrapped or
    unknown). Such a scan found nothing because detection failed, so it must
    not appear as an exposure improvement in the trend."""
    cur.execute("SELECT service_name FROM services WHERE scan_id = ?", (scan_id,))
    names = [str(r[0] or "").strip().lower() for r in cur.fetchall()]
    bad = sum(1 for n in names if n in ("", "tcpwrapped", "unknown"))
    return len(names) >= 3 and bad * 2 >= len(names)


def trend_points(scan_id, limit=8):
    import report_generator as rg
    conn = rg._get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT target_ip FROM scans WHERE id = ?", (scan_id,))
        row = cur.fetchone()
        if not row:
            return []
        cur.execute("SELECT id FROM scans WHERE target_ip = ? AND id <= ? "
                    "AND (id = ? OR EXISTS (SELECT 1 FROM vulnerabilities v WHERE v.scan_id = scans.id) "
                    "OR EXISTS (SELECT 1 FROM services s WHERE s.scan_id = scans.id)) "
                    "ORDER BY id DESC LIMIT ?", (row[0], scan_id, scan_id, limit))
        ids = [r[0] for r in cur.fetchall()][::-1]
        ids = [i for i in ids if not _scan_is_degraded(cur, i)]
        pts = []
        import web_risk  # web scanner findings count in the trend too
        db_path = web_risk.db_path_of(conn)
        for sid in ids:
            cur.execute("SELECT severity, cve_id FROM vulnerabilities WHERE scan_id = ?", (sid,))
            rows = [{"severity": r[0], "cve_id": r[1]} for r in cur.fetchall()]
            if db_path:
                try:
                    web = web_risk.load_web_vulns(sid, db_path)
                    for w in web:
                        w["severity"] = str(w["severity"]).title()
                    rows = web_risk.merge_vulns(rows, web)
                except Exception as exc:
                    log.warning("trend: web findings load failed for scan %s: %s", sid, exc)
            c = {s: 0 for s in rc.SEV_ORDER}
            for v in rows:
                c[rc.normalize_severity(v.get("severity"))] += 1
            pts.append((f"#{sid}", rc.exposure_index(c)))
        return pts
    finally:
        conn.close()


# --------------------------------------------------------------- orchestrator
def _add(result, key, title, fn, caption):
    try:
        path = fn()
    except Exception as exc:
        log.warning("chart %s failed: %s", key, exc)
        return
    if path:
        result[key] = {"path": path, "title": title, "caption": caption}


def build_from_inputs(scan_id, vulns, remediations, web_rows, out_dir,
                      audience="executive", risk_score=None, risk_grade=None,
                      trend=None):
    """Return an ordered dict: key -> {"path", "title", "caption"}."""
    os.makedirs(out_dir, exist_ok=True)

    def p(name):
        return os.path.join(out_dir, f"scan{scan_id}_{audience}_{name}.png")

    import web_risk
    db_path = None
    try:
        import report_generator as rg
        conn = rg._get_connection()
        try:
            db_path = web_risk.db_path_of(conn)
        finally:
            conn.close()
    except Exception:
        db_path = None
    if db_path:
        try:
            web_vulns = web_risk.load_web_vulns(scan_id, db_path)
            for w in web_vulns:
                w["severity"] = str(w["severity"]).title()
            vulns = web_risk.merge_vulns(vulns, web_vulns)
        except Exception as exc:
            log.warning("charts: web findings merge failed for scan %s: %s", scan_id, exc)

    sev = severity_counts(vulns)
    result = {}
    if audience == "executive":
        score = risk_score if risk_score is not None else rc.exposure_index(sev)
        _add(result, "gauge", "Overall Risk",
             lambda: rc.chart_gauge(score, p("gauge"), grade=risk_grade),
             f"Overall risk score {_fmt_score(score)}/100.")
        _add(result, "severity_donut", "Severity Distribution",
             lambda: rc.chart_severity_donut(sev, p("donut")),
             takeaway_severity(sev))
        status = remediation_status_counts(vulns, remediations)
        _add(result, "remediation", "Remediation Progress",
             lambda: rc.chart_remediation_progress(status, p("progress")),
             takeaway_remediation(status))
        b, a = before_after_index(vulns, remediations)
        _add(result, "before_after", "Risk Before vs After",
             lambda: rc.chart_before_after(b, a, p("beforeafter")),
             takeaway_before_after(b, a))
        pts = trend if trend is not None else []
        _add(result, "trend", "Risk Trend",
             lambda: rc.chart_trend(pts, p("trend")), takeaway_trend(pts))
    else:
        _add(result, "severity_bar", "Findings by Severity",
             lambda: rc.chart_severity_bar(sev, p("sevbar")),
             takeaway_severity(sev))
        svc = top_services(vulns)
        _add(result, "services", "Findings per Service",
             lambda: rc.chart_hbar(svc, p("services"),
                                   title="Findings per Service",
                                   xlabel="Number of findings",
                                   empty_msg="No service-level findings"),
             takeaway_services(svc))
        cats, matrix = web_severity_matrix(web_rows)
        _add(result, "web_heatmap", "Web Findings: Category vs Severity",
             lambda: rc.chart_heatmap(cats, matrix, p("webheat"),
                                      title="Web Findings: Category vs Severity"),
             takeaway_web(web_category_totals(web_rows)))
        _add(result, "roadmap", "Remediation Roadmap",
             lambda: rc.chart_roadmap_timeline(sev, p("roadmap")),
             "Suggested remediation windows: Critical/High within 30 days, "
             "Medium within 60 days, Low/Info within 90 days.")
    return result


def build_report_charts(scan_id, out_dir, audience="executive",
                        risk_score=None, risk_grade=None):
    scan, services, vulns, rems, web = collect_inputs(scan_id)
    trend = trend_points(scan_id) if audience == "executive" else None
    return build_from_inputs(scan_id, vulns, rems, web, out_dir, audience,
                             risk_score, risk_grade, trend)
