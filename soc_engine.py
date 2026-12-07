"""
SOC detection engine for AutoPwn Platform (Module 6, Part 1).

Two detection families:
  1. Asset drift: a completed scan is compared with the approved baseline
     of the same target (new open port, new CVE, changed service version).
  2. Account signals read from audit_log: brute force, password spraying,
     privilege probing and repeated attempts by blocked accounts.

Alerts are de-duplicated by a dedup_key. While an alert for that key is
still open (new or investigating) a new detection only updates it.
This module only detects and records. It never exploits or changes a target.
"""

import json
import logging
import sqlite3
import sys
from collections import Counter

log = logging.getLogger("autopwn.soc")

AUDIT_ENABLED = True
DEFAULT_WINDOW_MINUTES = 10

BRUTE_FORCE_MEDIUM = 5
BRUTE_FORCE_HIGH = 10
SPRAY_DISTINCT_EMAILS = 5
PROBING_MEDIUM = 5
PROBING_HIGH = 15
BLOCKED_RETRY_THRESHOLD = 3

# Reserved .invalid domain: never a real account (used by the test suites)
IGNORED_EMAIL_SUFFIXES = ("@autopwn-test.invalid",)
IGNORED_EMAIL_LIKE = "%" + IGNORED_EMAIL_SUFFIXES[0]

RISKY_PORTS = {21, 23, 69, 135, 139, 445, 512, 513, 514, 1433, 1521,
               3306, 3389, 5432, 5900, 6667}

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SCHEMA = """
CREATE TABLE IF NOT EXISTS soc_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'new'
        CHECK(status IN ('new', 'investigating', 'resolved', 'false_positive')),
    target TEXT,
    user_id INTEGER,
    scan_id INTEGER,
    detail TEXT,
    mitre TEXT,
    dedup_key TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    assigned_to INTEGER,
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_soc_alerts_open_dedup
    ON soc_alerts(dedup_key) WHERE status IN ('new', 'investigating');
CREATE INDEX IF NOT EXISTS idx_soc_alerts_status ON soc_alerts(status, severity);
CREATE TABLE IF NOT EXISTS asset_baseline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_ip TEXT NOT NULL UNIQUE,
    scan_id INTEGER,
    snapshot TEXT NOT NULL,
    set_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def _connect():
    from auth_system import get_db_connection
    conn = get_db_connection()
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema(conn):
    conn.executescript(SCHEMA)


def _window(minutes):
    return "-%d minutes" % int(minutes)


def _audit(user_id, target, severity, reason):
    if not AUDIT_ENABLED:
        return
    try:
        from auth_system import log_audit_event
        log_audit_event("soc_alert_created", user_id=user_id, target=target,
                        decision=severity, reason=reason[:300], decided_by="soc_engine")
    except Exception:
        log.warning("could not write soc_alert_created audit event", exc_info=True)


def _tally(results):
    created = sum(1 for _, was_created in results if was_created)
    return created, len(results) - created


def raise_alert(conn, rule_id, title, severity, dedup_key, target=None,
                user_id=None, scan_id=None, detail=None, mitre=None, count=1):
    """Create an alert or update the open alert with the same dedup_key.
    Returns (alert_id, created)."""
    existing = conn.execute(
        "SELECT id, severity FROM soc_alerts "
        "WHERE dedup_key = ? AND status IN ('new', 'investigating')",
        (dedup_key,),
    ).fetchone()
    if existing:
        keep = existing["severity"]
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(keep, 0):
            keep = severity
        conn.execute(
            "UPDATE soc_alerts SET last_seen = CURRENT_TIMESTAMP, "
            "occurrences = MAX(occurrences, ?), severity = ?, detail = COALESCE(?, detail) "
            "WHERE id = ?",
            (count, keep, detail, existing["id"]),
        )
        conn.commit()
        return existing["id"], False

    cur = conn.execute(
        "INSERT INTO soc_alerts (rule_id, title, severity, target, user_id, scan_id, "
        "detail, mitre, dedup_key, occurrences) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (rule_id, title, severity, target, user_id, scan_id, detail, mitre, dedup_key, count),
    )
    conn.commit()
    alert_id = cur.lastrowid
    # Audit only after the commit so two connections never hold write locks
    _audit(user_id, target, severity, "%s: %s" % (rule_id, title))
    return alert_id, True


# ---------------------------------------------------------------- accounts

def _parse_email(reason):
    if not reason or "email:" not in reason:
        return None
    return reason.split("email:", 1)[1].strip().lower() or None


def detect_failed_logins(conn, window_minutes=DEFAULT_WINDOW_MINUTES):
    rows = conn.execute(
        "SELECT reason FROM audit_log WHERE event_type = 'login_failed' "
        "AND created_at >= datetime('now', ?)",
        (_window(window_minutes),),
    ).fetchall()
    counts = Counter()
    for row in rows:
        email = _parse_email(row["reason"])
        if email and not email.endswith(IGNORED_EMAIL_SUFFIXES):
            counts[email] += 1

    results = []
    for email, n in sorted(counts.items()):
        if n >= BRUTE_FORCE_MEDIUM:
            severity = "high" if n >= BRUTE_FORCE_HIGH else "medium"
            results.append(raise_alert(
                conn, "brute_force", "Repeated failed logins for " + email, severity,
                "brute_force:" + email, target=email,
                detail="%d failed logins in the last %d minutes" % (n, window_minutes),
                mitre="T1110.001 Password Guessing", count=n))
    if len(counts) >= SPRAY_DISTINCT_EMAILS:
        total = sum(counts.values())
        results.append(raise_alert(
            conn, "password_spraying", "Failed logins against many different accounts",
            "high", "password_spraying:global",
            detail="%d failed logins across %d accounts in the last %d minutes"
                   % (total, len(counts), window_minutes),
            mitre="T1110.003 Password Spraying", count=total))
    return results


def detect_privilege_probing(conn, window_minutes=DEFAULT_WINDOW_MINUTES):
    rows = conn.execute(
        "SELECT a.user_id AS user_id, u.email AS email, COUNT(*) AS n "
        "FROM audit_log a JOIN users u ON u.id = a.user_id "
        "WHERE a.event_type IN ('unauthorized_role_attempt', 'unauthorized_admin_attempt') "
        "AND a.created_at >= datetime('now', ?) "
        "AND u.email NOT LIKE ? "
        "GROUP BY a.user_id, u.email HAVING COUNT(*) >= ?",
        (_window(window_minutes), IGNORED_EMAIL_LIKE, PROBING_MEDIUM),
    ).fetchall()
    results = []
    for row in rows:
        severity = "high" if row["n"] >= PROBING_HIGH else "medium"
        results.append(raise_alert(
            conn, "privilege_probing", "Repeated access to forbidden functions by " + row["email"],
            severity, "privilege_probing:%d" % row["user_id"], target=row["email"],
            user_id=row["user_id"],
            detail="%d denied requests in the last %d minutes" % (row["n"], window_minutes),
            mitre="T1078 Valid Accounts", count=row["n"]))
    return results


def detect_blocked_retries(conn, window_minutes=DEFAULT_WINDOW_MINUTES):
    rows = conn.execute(
        "SELECT a.user_id AS user_id, u.email AS email, COUNT(*) AS n "
        "FROM audit_log a JOIN users u ON u.id = a.user_id "
        "WHERE a.event_type = 'login_blocked' AND a.created_at >= datetime('now', ?) "
        "AND u.email NOT LIKE ? "
        "GROUP BY a.user_id, u.email HAVING COUNT(*) >= ?",
        (_window(window_minutes), IGNORED_EMAIL_LIKE, BLOCKED_RETRY_THRESHOLD),
    ).fetchall()
    results = []
    for row in rows:
        results.append(raise_alert(
            conn, "blocked_account_retry", "Blocked account keeps trying to log in: " + row["email"],
            "medium", "blocked_account_retry:%d" % row["user_id"], target=row["email"],
            user_id=row["user_id"],
            detail="%d blocked login attempts in the last %d minutes" % (row["n"], window_minutes),
            mitre="T1078 Valid Accounts", count=row["n"]))
    return results


def run_detection(conn=None, window_minutes=DEFAULT_WINDOW_MINUTES):
    own = conn is None
    if own:
        conn = _connect()
    try:
        ensure_schema(conn)
        results = []
        results += detect_failed_logins(conn, window_minutes)
        results += detect_privilege_probing(conn, window_minutes)
        results += detect_blocked_retries(conn, window_minutes)
        created, updated = _tally(results)
        return {"window_minutes": window_minutes, "new_alerts": created, "updated_alerts": updated}
    finally:
        if own:
            conn.close()


# ------------------------------------------------------------------- drift

def _norm_severity(value):
    text = str(value or "").strip().lower()
    if text == "moderate":
        text = "medium"
    return text if text in SEVERITY_RANK else "medium"


def build_snapshot(conn, scan_id):
    ports = {}
    for row in conn.execute(
        "SELECT port, protocol, service_name, product, version FROM services "
        "WHERE scan_id = ? AND (state IS NULL OR state = 'open')", (scan_id,)
    ).fetchall():
        if row["port"] is None:
            continue
        key = "%s/%s" % (row["port"], (row["protocol"] or "tcp").lower())
        label = " ".join(p for p in (row["product"], row["version"]) if p)
        ports[key] = (label or row["service_name"] or "").strip()
    cves = {}
    for row in conn.execute(
        "SELECT cve_id, severity FROM vulnerabilities WHERE scan_id = ? AND cve_id IS NOT NULL",
        (scan_id,),
    ).fetchall():
        cves[row["cve_id"]] = _norm_severity(row["severity"])
    return {"ports": ports, "cves": cves}


def set_baseline(conn, target_ip, scan_id, set_by="system"):
    ensure_schema(conn)
    snapshot = json.dumps(build_snapshot(conn, scan_id), sort_keys=True)
    conn.execute(
        "INSERT INTO asset_baseline (target_ip, scan_id, snapshot, set_by) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(target_ip) DO UPDATE SET scan_id = excluded.scan_id, "
        "snapshot = excluded.snapshot, set_by = excluded.set_by, created_at = CURRENT_TIMESTAMP",
        (target_ip, scan_id, snapshot, set_by),
    )
    conn.commit()


def analyze_scan(conn, scan_id):
    ensure_schema(conn)
    scan = conn.execute(
        "SELECT id, target_ip, status FROM scans WHERE id = ?", (scan_id,)
    ).fetchone()
    if scan is None:
        return {"status": "scan_not_found", "new_alerts": 0, "updated_alerts": 0, "findings": []}
    if scan["status"] != "completed":
        return {"status": "skipped_not_completed", "new_alerts": 0, "updated_alerts": 0, "findings": []}

    target = scan["target_ip"]
    base_row = conn.execute(
        "SELECT snapshot FROM asset_baseline WHERE target_ip = ?", (target,)
    ).fetchone()
    if base_row is None:
        set_baseline(conn, target, scan_id, "system")
        return {"status": "baseline_created", "new_alerts": 0, "updated_alerts": 0, "findings": []}

    baseline = json.loads(base_row["snapshot"])
    snapshot = build_snapshot(conn, scan_id)
    base_ports = baseline.get("ports", {})
    base_cves = baseline.get("cves", {})
    results = []
    findings = []

    for key, label in sorted(snapshot["ports"].items()):
        if key not in base_ports:
            number = int(key.split("/")[0])
            severity = "high" if number in RISKY_PORTS else "medium"
            title = "New open port %s on %s" % (key, target)
            findings.append(title)
            results.append(raise_alert(
                conn, "new_open_port", title, severity, "new_open_port:%s:%s" % (target, key),
                target=target, scan_id=scan_id,
                detail="Port %s (%s) is not part of the approved baseline." % (key, label or "unknown service"),
                mitre="T1190 Exploit Public-Facing Application"))
        elif label and base_ports[key] and label != base_ports[key]:
            title = "Service changed on %s port %s" % (target, key)
            findings.append(title)
            results.append(raise_alert(
                conn, "service_changed", title, "low", "service_changed:%s:%s" % (target, key),
                target=target, scan_id=scan_id,
                detail="Baseline: %s. Now: %s." % (base_ports[key], label)))

    for cve, severity in sorted(snapshot["cves"].items()):
        if cve not in base_cves:
            title = "New vulnerability %s on %s" % (cve, target)
            findings.append(title)
            results.append(raise_alert(
                conn, "new_vulnerability", title, severity, "new_vulnerability:%s:%s" % (target, cve),
                target=target, scan_id=scan_id,
                detail="%s was not present in the approved baseline." % cve,
                mitre="T1190 Exploit Public-Facing Application"))

    created, updated = _tally(results)
    return {"status": "compared", "new_alerts": created, "updated_alerts": updated, "findings": findings}


# --------------------------------------------------------------------- CLI

RESPONSE_ENABLED = True


def sweep_responses(conn):
    """Runs the automatic response playbooks (soc_response.py) over the open
    alerts. In monitor mode (the default) they only record what they would do.
    Returns the sweep summary, or None when switched off or when anything
    fails: a response problem must never break detection or a scan."""
    if not RESPONSE_ENABLED:
        return None
    try:
        import soc_response
        return soc_response.sweep(conn)
    except Exception:
        log.warning("SOC response sweep failed", exc_info=True)
        return None


def analyze_scan_standalone(scan_id):
    """Open a connection, compare one finished scan with its baseline, close it.
    Used by the scan pipeline. In monitor mode nothing is changed anywhere; in
    active mode the response playbooks may act (see soc_response.py)."""
    conn = _connect()
    try:
        result = analyze_scan(conn, scan_id)
        sweep_responses(conn)
        return result
    finally:
        conn.close()


def _cli(argv):
    command = argv[1] if len(argv) > 1 else "help"
    conn = _connect()
    try:
        ensure_schema(conn)
        if command == "detect":
            minutes = int(argv[2]) if len(argv) > 2 else DEFAULT_WINDOW_MINUTES
            print(run_detection(conn, minutes))
        elif command == "scan" and len(argv) > 2:
            print(analyze_scan(conn, int(argv[2])))
        elif command == "baseline" and len(argv) > 2:
            row = conn.execute("SELECT target_ip FROM scans WHERE id = ?", (int(argv[2]),)).fetchone()
            if row is None:
                print("[-] scan not found")
            else:
                set_baseline(conn, row["target_ip"], int(argv[2]), "cli")
                print("[+] baseline for %s set from scan %s" % (row["target_ip"], argv[2]))
        elif command == "alerts":
            rows = conn.execute(
                "SELECT id, severity, status, rule_id, title, occurrences, last_seen "
                "FROM soc_alerts ORDER BY id DESC LIMIT 20").fetchall()
            if not rows:
                print("(no alerts)")
            for r in rows:
                print("#%-4d %-8s %-13s x%-3d %s | %s" % (
                    r["id"], r["severity"], r["status"], r["occurrences"], r["rule_id"], r["title"]))
        else:
            print("usage: python3 soc_engine.py detect [minutes] | scan <scan_id> | baseline <scan_id> | alerts")
    finally:
        conn.close()


if __name__ == "__main__":
    _cli(sys.argv)
