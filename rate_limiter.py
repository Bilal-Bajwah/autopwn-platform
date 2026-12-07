"""
Trust-score based scan rate limiting for AutoPwn Platform.
Daily scan limits scale with a user's trust score, matching the
platform policy:
    0-30   -> blocked entirely, manual review required
    31-60  -> 2 scans/day
    61-80  -> 5 scans/day
    81-100 -> 10 scans/day
"""

from auth_system import get_db_connection

TRUST_TIERS = [
    (0, 30, 0),
    (31, 60, 2),
    (61, 80, 5),
    (81, 100, 10),
]


def get_daily_scan_limit(trust_score):
    for low, high, limit in TRUST_TIERS:
        if low <= trust_score <= high:
            return limit
    return 0


def count_scans_today(user_id):
    conn = get_db_connection()
    count = conn.execute(
        "SELECT COUNT(*) as c FROM scan_activity_log WHERE user_id = ? AND DATE(created_at) = DATE('now')",
        (user_id,),
    ).fetchone()["c"]
    conn.close()
    return count


def check_scan_allowed(user_id):
    """
    Returns (allowed: bool, message: str). Call this BEFORE executing
    any scan. Does not record anything by itself -- call
    record_scan_activity() separately once the scan actually starts.
    """
    conn = get_db_connection()
    user = conn.execute("SELECT trust_score, account_status FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()

    if user is None:
        return False, "User not found"

    if user["account_status"] != "active":
        return False, f"Account status is '{user['account_status']}', scanning is not permitted"

    limit = get_daily_scan_limit(user["trust_score"])
    if limit == 0:
        return False, "Trust score is in the 0-30 range; account requires manual admin review before scanning is allowed"

    used = count_scans_today(user_id)
    if used >= limit:
        return False, f"Daily scan limit reached ({used}/{limit}). Limit resets at midnight."

    return True, f"{used}/{limit} scans used today"


def record_scan_activity(user_id, target):
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO scan_activity_log (user_id, target) VALUES (?, ?)",
        (user_id, target),
    )
    conn.commit()
    conn.close()


def get_target_owner_user_id(target_ip):
    """
    Looks up which user's authorization request whitelisted this
    target IP, so scan-time rate limiting and anomaly checks can be
    tied to that user even though /api/scan authenticates via a
    static API key rather than a user session. Returns the most
    recently whitelisted owner, or None if the target was whitelisted
    through the legacy /api/whitelist route with no linked user.
    """
    conn = get_db_connection()
    row = conn.execute(
        """
        SELECT user_id FROM whitelisted_targets
        WHERE ip_or_cidr = ? AND user_id IS NOT NULL
        ORDER BY id DESC LIMIT 1
        """,
        (target_ip,),
    ).fetchone()
    conn.close()
    return row["user_id"] if row else None
