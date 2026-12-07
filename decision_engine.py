"""
Risk scoring and decision engine for AutoPwn Platform.
Given an authorization request, computes a 0-100 risk score from
verification status, account trust/role, target type, and recent
abuse signals, then automatically decides: auto_approved,
auto_rejected, or manual_queue. Approved requests are written
straight into whitelisted_targets with an expiry date.

This module deliberately never lets a request with a FAILED
verification auto-approve, and never lets an unverifiable target
type (home_ip) auto-approve, no matter how high the score is --
those always land in the manual queue for an admin to decide.
"""

from datetime import datetime, timedelta

from auth_system import get_db_connection, log_audit_event
from whitelist_service import resolve_whitelist_addresses, store_whitelist_entries, WhitelistError

AUTO_APPROVE_THRESHOLD = 80
AUTO_REJECT_THRESHOLD = 20
WHITELIST_VALIDITY_DAYS = 90
QUEUE_TIMEOUT_HOURS = 48

# Extra score for the strength of the proof, keyed by target type:
# DNS TXT (domain) > email domain match (company_ip) > academic email (lab_ip)
VERIFICATION_STRENGTH_BONUS = {"domain": 10, "company_ip": 5, "lab_ip": 0}

# Senior staff and the admin are accountable for a whole team
ROLE_CLEARANCE_BONUS = {"senior_offensive": 5, "senior_defensive": 5, "admin": 5}


def compute_risk_score(request_row, user_row, conn):
    score = 50  # neutral baseline

    # Verification outcome is the strongest signal. A verified request
    # earns a base bonus plus a bonus for the strength of the proof.
    if request_row["verification_status"] == "verified":
        score += 30 + VERIFICATION_STRENGTH_BONUS.get(request_row["target_type"], 0)
    elif request_row["verification_status"] == "failed":
        score -= 40
    else:
        score -= 10  # unverified / manual-only, treated cautiously

    # Account trust score (0-100, default 50) nudges the result
    score += (user_row["trust_score"] - 50) // 2

    # Employee clearance. Account age is deliberately NOT used: in a single
    # organization every account is created by the admin, so new accounts
    # are normal and must not be penalized.
    try:
        role = user_row["role"]
    except (KeyError, IndexError):
        role = None
    score += ROLE_CLEARANCE_BONUS.get(role, 0)

    # home_ip evidence is inherently weak -- cap it so it can never
    # reach the auto-approve threshold on its own
    if request_row["target_type"] == "home_ip":
        score = min(score, 50)

    # Pattern of recent rejections is an abuse signal
    recent_rejected = conn.execute(
        """
        SELECT COUNT(*) as c FROM authorization_requests
        WHERE user_id = ? AND decision IN ('auto_rejected', 'admin_rejected')
        AND created_at >= datetime('now', '-7 days')
        """,
        (user_row["id"],),
    ).fetchone()["c"]
    score -= recent_rejected * 10

    return max(0, min(100, score))


def decide(score, request_row):
    # home_ip can never be auto-decided -- always goes to an admin
    if request_row["target_type"] == "home_ip":
        return "manual_queue"

    if request_row["verification_status"] == "failed":
        return "auto_rejected"

    if score >= AUTO_APPROVE_THRESHOLD and request_row["verification_status"] == "verified":
        return "auto_approved"

    if score <= AUTO_REJECT_THRESHOLD:
        return "auto_rejected"

    return "manual_queue"


def evaluate_request(request_id):
    """
    Runs scoring + decision for one authorization request and
    applies the outcome (updates the row, whitelists the target
    if approved, writes an audit log entry). Call this right after
    a verification step completes.
    """
    conn = get_db_connection()
    req = conn.execute("SELECT * FROM authorization_requests WHERE id = ?", (request_id,)).fetchone()
    if req is None:
        conn.close()
        return None

    user = conn.execute("SELECT * FROM users WHERE id = ?", (req["user_id"],)).fetchone()
    if user is None:
        conn.close()
        return None

    score = compute_risk_score(req, user, conn)
    decision = decide(score, req)

    addresses, downgrade_note = [], ""
    if decision == "auto_approved":
        try:
            addresses = resolve_whitelist_addresses(req["target"])
        except WhitelistError as exc:
            # The target cannot be whitelisted automatically (for example the domain does not
            # resolve), so an administrator has to decide.
            decision = "manual_queue"
            downgrade_note = f"; automatic approval downgraded: {exc}"

    conn.execute(
        "UPDATE authorization_requests SET risk_score = ?, decision = ?, decided_at = CURRENT_TIMESTAMP WHERE id = ?",
        (score, decision, request_id),
    )

    if decision == "auto_approved":
        expires_at = datetime.utcnow() + timedelta(days=WHITELIST_VALIDITY_DAYS)
        store_whitelist_entries(conn, addresses, req["target"], req["user_id"], request_id)
        conn.execute(
            "UPDATE authorization_requests SET expires_at = ? WHERE id = ?",
            (expires_at.isoformat(), request_id),
        )

    conn.commit()
    conn.close()

    log_audit_event(
        "authorization_decision",
        user_id=req["user_id"],
        target=req["target"],
        decision=decision,
        reason=f"risk_score={score}, verification_status={req['verification_status']}{downgrade_note}",
        decided_by="system",
    )

    if decision == "auto_rejected":
        from anomaly_engine import check_repeated_rejections
        check_repeated_rejections(req["user_id"])

    return {"request_id": request_id, "risk_score": score, "decision": decision}


def apply_queue_timeouts():
    """
    Safe-default handler for requests stuck in manual_queue past
    QUEUE_TIMEOUT_HOURS with no admin action. Conservative choice:
    auto-reject rather than silently granting access. An admin can
    still manually approve the target again at any time afterward.
    Call this periodically (e.g. from a cron job, or opportunistically
    whenever the admin queue is viewed).
    """
    conn = get_db_connection()
    window = f"-{QUEUE_TIMEOUT_HOURS} hours"

    stale = conn.execute(
        "SELECT id, user_id, target FROM authorization_requests WHERE decision = 'manual_queue' AND created_at <= datetime('now', ?)",
        (window,),
    ).fetchall()

    for row in stale:
        conn.execute(
            "UPDATE authorization_requests SET decision = 'auto_rejected', decided_at = CURRENT_TIMESTAMP WHERE id = ?",
            (row["id"],),
        )
        # log_audit_event writes through its own connection, so release the write lock first.
        conn.commit()
        log_audit_event(
            "authorization_decision",
            user_id=row["user_id"],
            target=row["target"],
            decision="auto_rejected",
            reason=f"Queue timeout after {QUEUE_TIMEOUT_HOURS}h with no admin action",
            decided_by="system",
        )

    conn.commit()
    conn.close()
    return len(stale)
