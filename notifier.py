"""
notifier.py - e-mail notifications for AutoPwn Platform (Module 6, Part 4).

Settings come from the environment (the names the project already declares):
  SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASS,
  AUTOPWN_MAIL_FROM (default: SMTP_USER), AUTOPWN_SMTP_STARTTLS (default 1)
Port 465 uses an implicit TLS connection, every other port uses STARTTLS.

Without SMTP_HOST (and a sender address) nothing is sent: the message is
printed to the server console instead (status "console"), like the old
placeholders did. The body of a message is never stored: notification_log
keeps only the recipient, subject, kind, status and a short detail.

This module never raises: a mail problem must not break a request or a scan.
Callers must not hold an uncommitted database write while they call it.
"""

import logging
import os
import re
import smtplib
import ssl
from email.message import EmailMessage

log = logging.getLogger("autopwn.notifier")

IGNORED_EMAIL_SUFFIXES = ("@autopwn-test.invalid",)
DEFAULT_COOLDOWN_MINUTES = 60
SMTP_TIMEOUT_SECONDS = 15
MAX_SUBJECT_CHARS = 150
MAX_BODY_CHARS = 5000
MAX_DETAIL_CHARS = 200
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
NOTIFY_MIN_SEVERITY = "high"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS notification_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK(status IN ('sent', 'console', 'failed', 'suppressed', 'invalid')),
    detail TEXT,
    dedupe_key TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_notification_dedupe
    ON notification_log(dedupe_key, to_addr, created_at);
"""


def _settings():
    user = os.environ.get("SMTP_USER", "").strip()
    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
    except ValueError:
        port = 587
    return {
        "host": os.environ.get("SMTP_HOST", "").strip(),
        "port": port,
        "user": user,
        "password": os.environ.get("SMTP_PASS", ""),
        "sender": os.environ.get("AUTOPWN_MAIL_FROM", "").strip() or user,
        "starttls": os.environ.get("AUTOPWN_SMTP_STARTTLS", "1").strip() != "0",
    }


def is_configured():
    settings = _settings()
    return bool(settings["host"] and settings["sender"])


def _connect():
    from database import get_connection
    return get_connection()


def ensure_schema(conn):
    conn.executescript(SCHEMA)


def _clean_line(text, limit):
    return re.sub(r"[\r\n\t]+", " ", str(text or "")).strip()[:limit]


def _record(conn, to_addr, subject, kind, status, detail=None, dedupe_key=None):
    try:
        ensure_schema(conn)
        conn.execute(
            "INSERT INTO notification_log (to_addr, subject, kind, status, detail, dedupe_key) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (to_addr, subject, kind, status, (detail or "")[:MAX_DETAIL_CHARS], dedupe_key),
        )
        conn.commit()
    except Exception:
        log.warning("could not write notification_log", exc_info=True)


def _smtp_send(settings, to_addr, subject, body):
    message = EmailMessage()
    message["From"] = settings["sender"]
    message["To"] = to_addr
    message["Subject"] = subject
    message.set_content(body)
    implicit_tls = settings["port"] == 465
    if implicit_tls:
        client = smtplib.SMTP_SSL(settings["host"], settings["port"],
                                  timeout=SMTP_TIMEOUT_SECONDS, context=ssl.create_default_context())
    else:
        client = smtplib.SMTP(settings["host"], settings["port"], timeout=SMTP_TIMEOUT_SECONDS)
    with client:
        if not implicit_tls and settings["starttls"]:
            client.ehlo()
            client.starttls(context=ssl.create_default_context())
            client.ehlo()
        if settings["user"]:
            client.login(settings["user"], settings["password"])
        client.send_message(message)


def send_email(to_addr, subject, body, kind="general", dedupe_key=None, conn=None):
    """Sends (or prints) one message and records it. Returns {"status", "detail"}."""
    own = conn is None
    to_addr = str(to_addr or "").strip()
    subject = _clean_line(subject, MAX_SUBJECT_CHARS)
    body = str(body or "")[:MAX_BODY_CHARS]
    result = {"status": "failed", "detail": "unexpected error"}
    try:
        if own:
            conn = _connect()
        if not EMAIL_RE.fullmatch(to_addr) or not subject:
            result = {"status": "invalid", "detail": "bad recipient or empty subject"}
        elif to_addr.lower().endswith(IGNORED_EMAIL_SUFFIXES):
            result = {"status": "suppressed", "detail": "reserved test domain"}
        elif not is_configured():
            print("[EMAIL - SMTP not configured] To: %s | Subject: %s\n%s" % (to_addr, subject, body))
            result = {"status": "console", "detail": "SMTP is not configured"}
        else:
            try:
                _smtp_send(_settings(), to_addr, subject, body)
                result = {"status": "sent", "detail": ""}
            except (smtplib.SMTPException, OSError) as exc:
                result = {"status": "failed", "detail": "%s: %s" % (type(exc).__name__, exc)}
        _record(conn, to_addr or "(empty)", subject or "(empty)", kind,
                result["status"], result["detail"], dedupe_key)
    except Exception:
        log.warning("send_email failed unexpectedly", exc_info=True)
        result = {"status": "failed", "detail": "unexpected error"}
    finally:
        if own and conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return result


def send_once(dedupe_key, to_addr, subject, body, kind="alert",
              cooldown_minutes=DEFAULT_COOLDOWN_MINUTES, conn=None):
    """Like send_email, but skips a recipient that already got this dedupe_key
    inside the cooldown. A failed delivery also counts, so a broken mail
    server is not hammered on every detection run."""
    own = conn is None
    try:
        if own:
            conn = _connect()
        ensure_schema(conn)
        row = conn.execute(
            "SELECT 1 FROM notification_log WHERE dedupe_key = ? AND to_addr = ? "
            "AND status IN ('sent', 'console', 'failed') "
            "AND created_at >= datetime('now', ?) LIMIT 1",
            (dedupe_key, to_addr, "-%d minutes" % int(cooldown_minutes)),
        ).fetchone()
        if row:
            return {"status": "skipped", "detail": "already notified inside the cooldown"}
        return send_email(to_addr, subject, body, kind, dedupe_key, conn)
    except Exception:
        log.warning("send_once failed unexpectedly", exc_info=True)
        return {"status": "failed", "detail": "unexpected error"}
    finally:
        if own and conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def admin_recipients(conn):
    rows = conn.execute(
        "SELECT email FROM users WHERE (is_admin = 1 OR role = 'admin') "
        "AND account_status = 'active' AND email_verified = 1"
    ).fetchall()
    return [r["email"] for r in rows
            if r["email"] and not r["email"].lower().endswith(IGNORED_EMAIL_SUFFIXES)]


def _field(alert, key):
    value = alert.get(key)
    text = "" if value is None else str(value).strip()
    return text if text else "-"


def format_alert_email(alert):
    severity = _field(alert, "severity").upper()
    if severity == "-":
        severity = "UNKNOWN"
    title = _clean_line(alert.get("title"), 100) or "Security alert"
    subject = _clean_line("[AutoPwn SOC] %s: %s" % (severity, title), MAX_SUBJECT_CHARS)
    lines = [
        "AutoPwn SOC security alert",
        "",
        "Severity   : %s" % severity,
        "Alert      : %s" % title,
        "Target     : %s" % _field(alert, "target"),
        "Rule       : %s" % _field(alert, "rule_id"),
        "Seen       : %s time(s)" % _field(alert, "occurrences"),
        "First seen : %s" % _field(alert, "first_seen"),
        "Last seen  : %s" % _field(alert, "last_seen"),
        "MITRE      : %s" % _field(alert, "mitre"),
        "",
        "Details:",
        _field(alert, "detail"),
        "",
        "Review this alert in the SOC tab of the AutoPwn dashboard.",
        "This is an automated message. Please do not reply.",
    ]
    return subject, "\n".join(lines)


def notify_admins_of_alert(alert, conn=None, min_severity=NOTIFY_MIN_SEVERITY):
    """Mails every active administrator about an alert at or above min_severity.
    Returns the list of per-recipient results (empty when below the level)."""
    if SEVERITY_RANK.get(str(alert.get("severity")), 0) < SEVERITY_RANK.get(min_severity, 3):
        return []
    own = conn is None
    results = []
    try:
        if own:
            conn = _connect()
        subject, body = format_alert_email(alert)
        key = "alert:%s" % alert.get("id")
        for address in admin_recipients(conn):
            results.append(send_once(key, address, subject, body, "soc_alert", conn=conn))
    except Exception:
        log.warning("could not notify the administrators", exc_info=True)
    finally:
        if own and conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return results
