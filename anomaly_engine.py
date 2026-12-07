"""
Continuous anomaly monitoring and trust score automation for
AutoPwn Platform. Detects abnormal usage patterns and can
automatically suspend an account without waiting for an admin,
matching the platform policy's "Suspicious activity -20" and
"Reported by admin -50" trust score rules.
"""

from datetime import datetime, timedelta

from auth_system import get_db_connection, log_audit_event

RAPID_FIRE_WINDOW_MINUTES = 10
RAPID_FIRE_MAX_SCANS = 4
RECENT_REJECTION_WINDOW_DAYS = 1
RECENT_REJECTION_AUTO_PAUSE_THRESHOLD = 3

TRUST_SCORE_MIN = 0
TRUST_SCORE_MAX = 100


def adjust_trust_score(user_id, delta, reason, decided_by="system"):
    conn = get_db_connection()
    user = conn.execute("SELECT trust_score FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        conn.close()
        return None

    new_score = max(TRUST_SCORE_MIN, min(TRUST_SCORE_MAX, user["trust_score"] + delta))
    conn.execute("UPDATE users SET trust_score = ? WHERE id = ?", (new_score, user_id))
    conn.commit()
    conn.close()

    log_audit_event(
        "trust_score_adjusted", user_id=user_id,
        reason=f"{reason} (delta={delta:+d}, new_score={new_score})",
        decided_by=decided_by,
    )
    return new_score


def auto_pause_user(user_id, reason):
    conn = get_db_connection()
    admin_row = conn.execute("SELECT is_admin FROM users WHERE id = ?", (user_id,)).fetchone()
    if admin_row is not None and admin_row["is_admin"]:
        conn.close()
        log_audit_event("auto_pause_skipped", user_id=user_id,
                        reason=f"Administrator accounts are never auto-paused: {reason}", decided_by="system")
        return
    conn.execute("UPDATE users SET account_status = 'suspended' WHERE id = ?", (user_id,))
    conn.execute(
        "INSERT INTO anomaly_flags (user_id, flag_type, detail) VALUES (?, ?, ?)",
        (user_id, "auto_pause", reason),
    )
    conn.commit()
    conn.close()

    log_audit_event("account_auto_paused", user_id=user_id, reason=reason, decided_by="system")


def flag_anomaly(user_id, flag_type, detail):
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO anomaly_flags (user_id, flag_type, detail) VALUES (?, ?, ?)",
        (user_id, flag_type, detail),
    )
    conn.commit()
    conn.close()
    log_audit_event("anomaly_flagged", user_id=user_id, reason=f"{flag_type}: {detail}", decided_by="system")


def check_rapid_fire_scanning(user_id):
    """
    If a user starts an unusually high number of scans in a short
    window, flag it and auto-pause the account. Call this right
    after record_scan_activity() in rate_limiter.py.
    """
    conn = get_db_connection()
    window = f"-{RAPID_FIRE_WINDOW_MINUTES} minutes"
    recent_count = conn.execute(
        "SELECT COUNT(*) as c FROM scan_activity_log WHERE user_id = ? AND created_at >= datetime('now', ?)",
        (user_id, window),
    ).fetchone()["c"]
    conn.close()

    if recent_count > RAPID_FIRE_MAX_SCANS:
        reason = f"{recent_count} scans started within {RAPID_FIRE_WINDOW_MINUTES} minutes (threshold: {RAPID_FIRE_MAX_SCANS})"
        flag_anomaly(user_id, "rapid_fire_scanning", reason)
        adjust_trust_score(user_id, -20, "Suspicious activity: rapid-fire scanning pattern")
        auto_pause_user(user_id, reason)
        return True

    return False


def check_repeated_rejections(user_id):
    """
    If a user's authorization requests keep getting rejected in a
    short window, that is a strong signal of attempts to scan
    unauthorized targets. Call this after a request is rejected
    (auto_rejected or admin_rejected).
    """
    conn = get_db_connection()
    window = f"-{RECENT_REJECTION_WINDOW_DAYS} days"
    rejected_count = conn.execute(
        """
        SELECT COUNT(*) as c FROM authorization_requests
        WHERE user_id = ? AND decision IN ('auto_rejected', 'admin_rejected') AND created_at >= datetime('now', ?)
        """,
        (user_id, window),
    ).fetchone()["c"]
    conn.close()

    if rejected_count >= RECENT_REJECTION_AUTO_PAUSE_THRESHOLD:
        reason = f"{rejected_count} rejected authorization requests within {RECENT_REJECTION_WINDOW_DAYS} day(s)"
        flag_anomaly(user_id, "repeated_rejections", reason)
        adjust_trust_score(user_id, -20, "Suspicious activity: repeated authorization rejections")
        auto_pause_user(user_id, reason)
        return True

    return False


def apply_clean_usage_bonus():
    """
    Rewards accounts that have been active, verified, and free of
    any anomaly flags or rejections for 30+ days with a small trust
    score boost, matching the platform policy's "30 days clean
    usage +5" rule. Safe to call repeatedly (e.g. opportunistically
    on admin dashboard load, or from a daily cron job) -- it only
    ever grants the bonus once per 30-day window per user because
    it checks the most recent bonus event in audit_log.
    """
    conn = get_db_connection()
    cutoff = (datetime.utcnow() - timedelta(days=30)).isoformat()

    candidates = conn.execute(
        """
        SELECT id FROM users
        WHERE account_status = 'active' AND email_verified = 1 AND trust_score < 100
        AND created_at <= ?
        """,
        (cutoff,),
    ).fetchall()

    boosted = 0
    for row in candidates:
        user_id = row["id"]

        had_recent_issue = conn.execute(
            """
            SELECT COUNT(*) as c FROM anomaly_flags WHERE user_id = ? AND created_at >= ?
            UNION ALL
            SELECT COUNT(*) FROM authorization_requests
            WHERE user_id = ? AND decision IN ('auto_rejected', 'admin_rejected') AND created_at >= ?
            """,
            (user_id, cutoff, user_id, cutoff),
        ).fetchall()
        total_issues = sum(r["c"] for r in had_recent_issue)

        last_bonus = conn.execute(
            """
            SELECT created_at FROM audit_log
            WHERE user_id = ? AND event_type = 'trust_score_adjusted' AND reason LIKE 'Clean usage%'
            ORDER BY created_at DESC LIMIT 1
            """,
            (user_id,),
        ).fetchone()
        bonus_due = last_bonus is None or last_bonus["created_at"] <= cutoff

        if total_issues == 0 and bonus_due:
            conn.close()
            adjust_trust_score(user_id, 5, "Clean usage bonus: 30 days with no anomalies or rejections")
            conn = get_db_connection()
            boosted += 1

    conn.close()
    return boosted
