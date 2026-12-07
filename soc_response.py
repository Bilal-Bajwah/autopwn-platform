"""
soc_response.py - automatic response playbooks (Module 6, Part 3).

The sweep looks at every open SOC alert and, for the rules that have a
playbook, either records what it would do (monitor mode, the default) or does
it (active mode, switched on by the administrator):

  privilege_probing (high or critical)  -> suspend the employee account
  new_vulnerability                     -> ask the remediation engine for a fix
  every other rule                      -> no action (the alert stays for a human)

High and critical alerts are also mailed to the administrators (once per day
per alert and recipient), in both modes.

Safety rules, applied before any action:
  * administrator accounts are never suspended;
  * nothing is done while the kill switch is active, or when it cannot be read;
  * fixes are never requested for the platform host or for a target that is
    not (or no longer) whitelisted;
  * the remediation engine keeps its own rules: safe fixes are applied, risky
    fixes wait for a senior defensive analyst, the rest stay advisory, and
    AUTOPWN_DRY_RUN still applies;
  * every decision is written to soc_response_log, and executed, blocked and
    failed actions also to the audit log.

Nothing here exploits anything: the platform only defends.
"""

import logging
import re
import sqlite3
import threading

import notifier

log = logging.getLogger("autopwn.soc.response")

AUDIT_ENABLED = True
MODES = ("monitor", "active")
DEFAULT_MODE = "monitor"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SUSPEND_MIN_SEVERITY = "high"
NOTIFY_MIN_SEVERITY = "high"
NOTIFY_COOLDOWN_MINUTES = 24 * 60
RETRY_COOLDOWN_MINUTES = 60
MAX_DETAIL_CHARS = 300
CVE_KEY_RE = re.compile(r"^new_vulnerability:(.+):(CVE-\d{4}-\d{4,})$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS soc_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS soc_response_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('executed', 'simulated', 'blocked', 'failed')),
    mode TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_soc_response_alert
    ON soc_response_log(alert_id, action, status);
"""

_SWEEP_LOCK = threading.Lock()


def ensure_schema(conn):
    conn.executescript(SCHEMA)


# ------------------------------------------- hooks to the rest of the platform
# Each one is a separate function so the test suite can replace it.

def _kill_switch_active(conn):
    """True when the kill switch is on. A kill switch that cannot be read
    counts as on: automatic actions must fail safe."""
    try:
        row = conn.execute("SELECT kill_switch_active FROM platform_settings WHERE id = 1").fetchone()
    except sqlite3.Error:
        return True
    return bool(row["kill_switch_active"]) if row else False


def _is_platform_host(address):
    from host_guard import is_platform_host
    return is_platform_host(address)


def _is_whitelisted(address):
    from scanner.authorization import is_ip_whitelisted
    return is_ip_whitelisted(address)


def _pause_user(user_id, reason):
    from anomaly_engine import auto_pause_user
    auto_pause_user(user_id, reason)


def _remediate(scan_id, vulnerability_id, cve_id, target_ip):
    from remediation_engine import remediate_vulnerability
    return remediate_vulnerability(scan_id=scan_id, vulnerability_id=vulnerability_id,
                                   cve_id=cve_id, target_ip=target_ip)


# ------------------------------------------------------------------- settings

def get_mode(conn):
    ensure_schema(conn)
    row = conn.execute("SELECT value FROM soc_settings WHERE key = 'response_mode'").fetchone()
    if row and row["value"] in MODES:
        return row["value"]
    return DEFAULT_MODE


def set_mode(conn, mode, updated_by):
    if mode not in MODES:
        raise ValueError("mode must be one of: " + ", ".join(MODES))
    ensure_schema(conn)
    conn.execute(
        "INSERT INTO soc_settings (key, value, updated_by) VALUES ('response_mode', ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
        "updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
        (mode, updated_by),
    )
    conn.commit()


# -------------------------------------------------------------------- logging

def _audit(alert_id, action, status, detail):
    if not AUDIT_ENABLED:
        return
    try:
        from auth_system import log_audit_event
        log_audit_event("soc_response_action", decision=status,
                        reason=("alert #%s %s: %s" % (alert_id, action, detail))[:300],
                        decided_by="soc_response")
    except Exception:
        log.warning("could not write the soc_response_action audit event", exc_info=True)


def _log(conn, alert_id, action, status, mode, detail):
    detail = str(detail or "")[:MAX_DETAIL_CHARS]
    conn.execute(
        "INSERT INTO soc_response_log (alert_id, action, status, mode, detail) VALUES (?, ?, ?, ?, ?)",
        (alert_id, action, status, mode, detail),
    )
    conn.commit()
    if status != "simulated":
        # Audit only after the commit so two connections never hold write locks
        _audit(alert_id, action, status, detail)
    return status


def _already_handled(conn, alert_id, action, mode):
    row = conn.execute(
        "SELECT 1 FROM soc_response_log WHERE alert_id = ? AND action = ? "
        "AND (status = 'executed' "
        "     OR (status = 'simulated' AND ? = 'monitor') "
        "     OR (status IN ('blocked', 'failed') AND created_at >= datetime('now', ?))) "
        "LIMIT 1",
        (alert_id, action, mode, "-%d minutes" % RETRY_COOLDOWN_MINUTES),
    ).fetchone()
    return row is not None


# ------------------------------------------------------------------ playbooks

def _tell_employee(conn, user, alert):
    subject = "[AutoPwn SOC] Your account has been suspended"
    body = ("Your AutoPwn account was suspended automatically because the security "
            "monitoring detected unusual activity.\n\n"
            "Please contact the platform administrator to have it reviewed.\n"
            "This is an automated message. Please do not reply.")
    notifier.send_once("suspended:%d:%d" % (user["id"], alert["id"]), user["email"],
                       subject, body, kind="account_suspended", conn=conn)


def _handle_suspend(conn, alert, mode):
    action = "suspend_account"
    if SEVERITY_RANK.get(alert["severity"], 0) < SEVERITY_RANK[SUSPEND_MIN_SEVERITY]:
        return None
    if _already_handled(conn, alert["id"], action, mode):
        return None

    user_id = alert["user_id"]
    if user_id is None:
        return _log(conn, alert["id"], action, "blocked", mode, "the alert has no user account")
    user = conn.execute(
        "SELECT id, email, role, is_admin, account_status FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if user is None:
        return _log(conn, alert["id"], action, "blocked", mode, "the account no longer exists")
    if user["is_admin"] or user["role"] == "admin":
        return _log(conn, alert["id"], action, "blocked", mode,
                    "administrator accounts are never suspended automatically")
    if user["account_status"] != "active":
        return _log(conn, alert["id"], action, "blocked", mode,
                    "the account is already %s" % user["account_status"])
    if _kill_switch_active(conn):
        return _log(conn, alert["id"], action, "blocked", mode,
                    "the kill switch is active or could not be read")
    if mode != "active":
        return _log(conn, alert["id"], action, "simulated", mode,
                    "monitor mode: would suspend %s" % user["email"])

    reason = "SOC automatic response to alert #%d: %s" % (alert["id"], alert["title"])
    conn.commit()
    try:
        _pause_user(user_id, reason)
    except Exception as exc:
        return _log(conn, alert["id"], action, "failed", mode,
                    "the pause request raised %s" % type(exc).__name__)
    after = conn.execute("SELECT account_status FROM users WHERE id = ?", (user_id,)).fetchone()
    if not after or after["account_status"] != "suspended":
        return _log(conn, alert["id"], action, "failed", mode, "the account was not suspended")
    status = _log(conn, alert["id"], action, "executed", mode, "account %s suspended" % user["email"])
    try:
        _tell_employee(conn, user, alert)
    except Exception:
        log.warning("could not notify the suspended employee", exc_info=True)
    return status


def _handle_fix(conn, alert, mode):
    action = "request_fix"
    if _already_handled(conn, alert["id"], action, mode):
        return None

    match = CVE_KEY_RE.match(alert["dedup_key"] or "")
    if not match:
        return _log(conn, alert["id"], action, "blocked", mode, "the alert has no CVE identifier")
    target = alert["target"] or match.group(1)
    cve_id = match.group(2)
    scan_id = alert["scan_id"]
    if scan_id is None:
        return _log(conn, alert["id"], action, "blocked", mode, "the alert has no scan")
    row = conn.execute(
        "SELECT id FROM vulnerabilities WHERE scan_id = ? AND cve_id = ? LIMIT 1", (scan_id, cve_id)
    ).fetchone()
    if row is None:
        return _log(conn, alert["id"], action, "blocked", mode, "the vulnerability record was not found")
    if _kill_switch_active(conn):
        return _log(conn, alert["id"], action, "blocked", mode,
                    "the kill switch is active or could not be read")
    if _is_platform_host(target):
        return _log(conn, alert["id"], action, "blocked", mode, "the target is the platform host")
    if not _is_whitelisted(target):
        return _log(conn, alert["id"], action, "blocked", mode, "the target is not whitelisted")
    if mode != "active":
        return _log(conn, alert["id"], action, "simulated", mode,
                    "monitor mode: would request a fix for %s on %s" % (cve_id, target))

    conn.commit()
    try:
        outcome = _remediate(scan_id, row["id"], cve_id, target)
    except Exception as exc:
        return _log(conn, alert["id"], action, "failed", mode,
                    "the remediation request raised %s: %s" % (type(exc).__name__, exc))
    outcome = outcome if isinstance(outcome, dict) else {}
    result = str(outcome.get("status") or "unknown")
    detail = "status=%s: %s" % (result, str(outcome.get("message") or "")[:150])
    return _log(conn, alert["id"], action, "failed" if result == "failed" else "executed", mode, detail)


PLAYBOOKS = {
    "privilege_probing": ("suspend_account", _handle_suspend),
    "new_vulnerability": ("request_fix", _handle_fix),
}


def describe_playbooks():
    return [
        {"rule_id": "all rules", "action": "notify_admins",
         "summary": "High and critical alerts are mailed to the administrators, once per day per alert."},
        {"rule_id": "privilege_probing", "action": "suspend_account",
         "summary": "Suspends the employee account (high severity or above) and tells the employee. "
                    "Administrator accounts are never touched."},
        {"rule_id": "new_vulnerability", "action": "request_fix",
         "summary": "Asks the remediation engine for a fix: safe fixes are applied, risky fixes wait for a "
                    "senior defensive analyst, the rest stay advisory."},
    ]


# ---------------------------------------------------------------------- sweep

def _notify(conn, alert, summary):
    if SEVERITY_RANK.get(alert["severity"], 0) < SEVERITY_RANK[NOTIFY_MIN_SEVERITY]:
        return
    subject, body = notifier.format_alert_email(alert)
    for address in notifier.admin_recipients(conn):
        result = notifier.send_once("alert:%s" % alert["id"], address, subject, body,
                                    kind="soc_alert", cooldown_minutes=NOTIFY_COOLDOWN_MINUTES, conn=conn)
        if result["status"] in ("sent", "console"):
            summary["notified"] += 1


def sweep(conn):
    """Runs the notifications and the playbooks over every open alert.
    Returns a summary dict. A second sweep started while one is running
    returns at once with busy=True."""
    summary = {"mode": None, "alerts": 0, "notified": 0, "executed": 0,
               "simulated": 0, "blocked": 0, "failed": 0, "busy": False}
    if not _SWEEP_LOCK.acquire(blocking=False):
        summary["busy"] = True
        return summary
    try:
        ensure_schema(conn)
        mode = get_mode(conn)
        summary["mode"] = mode
        rows = conn.execute(
            "SELECT id, rule_id, title, severity, target, user_id, scan_id, detail, mitre, "
            "dedup_key, occurrences, first_seen, last_seen FROM soc_alerts "
            "WHERE status IN ('new', 'investigating') ORDER BY id"
        ).fetchall()
        for row in rows:
            alert = dict(row)
            summary["alerts"] += 1
            try:
                _notify(conn, alert, summary)
            except Exception:
                log.warning("could not notify about alert #%s", alert["id"], exc_info=True)
            entry = PLAYBOOKS.get(alert["rule_id"])
            if entry is None:
                continue
            action, handler = entry
            try:
                status = handler(conn, alert, mode)
            except Exception as exc:
                log.warning("playbook %s crashed for alert #%s", action, alert["id"], exc_info=True)
                try:
                    status = _log(conn, alert["id"], action, "failed", mode,
                                  "unexpected error: %s" % type(exc).__name__)
                except Exception:
                    status = "failed"
            if status in ("executed", "simulated", "blocked", "failed"):
                summary[status] += 1
    finally:
        _SWEEP_LOCK.release()
    return summary


def recent_actions(conn, limit=50):
    ensure_schema(conn)
    rows = conn.execute(
        "SELECT l.id, l.alert_id, l.action, l.status, l.mode, l.detail, l.created_at, "
        "a.title AS alert_title FROM soc_response_log l "
        "LEFT JOIN soc_alerts a ON a.id = l.alert_id ORDER BY l.id DESC LIMIT ?",
        (int(limit),),
    ).fetchall()
    return [dict(row) for row in rows]
