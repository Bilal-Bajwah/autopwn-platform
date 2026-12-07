"""
Admin control panel for AutoPwn Platform.
Lets an admin review the manual authorization queue, approve or
reject individual requests, suspend/ban/reactivate users, view the
audit log, and operate the emergency kill switch. Also installs a
global before_request hook that blocks all non-essential API calls
the instant the kill switch is turned on.
"""

from datetime import datetime, timedelta

from flask import Blueprint, request, jsonify, session

from auth_system import get_db_connection, log_audit_event, login_required, admin_required
from decision_engine import apply_queue_timeouts, WHITELIST_VALIDITY_DAYS
from rbac import admin_user_required
from whitelist_service import whitelist_authorized_target, WhitelistError

admin_bp = Blueprint("admin", __name__)

# Paths that must always stay reachable even when the kill switch is
# active -- otherwise the admin could lock themselves out.
KILL_SWITCH_ALLOWED_PREFIXES = ("/api/login", "/api/logout", "/api/me", "/api/admin")


def is_kill_switch_active():
    conn = get_db_connection()
    row = conn.execute("SELECT kill_switch_active FROM platform_settings WHERE id = 1").fetchone()
    conn.close()
    return bool(row["kill_switch_active"]) if row else False


def register_kill_switch_guard(app):
    """
    Call this once from app.py after both blueprints are registered.
    Blocks every request outside the always-allowed paths while the
    kill switch is active, regardless of which blueprint handles it.
    """
    @app.before_request
    def _enforce_kill_switch():
        if request.path.startswith(KILL_SWITCH_ALLOWED_PREFIXES):
            return None
        if request.path in ("/api/register", "/api/verify-email"):
            return None
        if is_kill_switch_active():
            return jsonify({
                "error": "Platform is currently locked by the administrator. All actions are suspended."
            }), 503
        return None


@admin_bp.route("/api/admin/queue", methods=["GET"])
@admin_user_required
def view_queue():
    from anomaly_engine import apply_clean_usage_bonus
    timed_out_count = apply_queue_timeouts()
    bonus_count = apply_clean_usage_bonus()

    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT ar.id, ar.target, ar.target_type, ar.verification_method,
               ar.verification_status, ar.risk_score, ar.decision, ar.created_at,
               u.id as user_id, u.full_name, u.email, u.trust_score, u.account_status
        FROM authorization_requests ar
        JOIN users u ON u.id = ar.user_id
        WHERE ar.decision = 'manual_queue'
        ORDER BY ar.created_at ASC
        """
    ).fetchall()
    conn.close()

    return jsonify({
        "auto_timed_out_just_now": timed_out_count,
        "trust_bonus_applied_to": bonus_count,
        "pending_count": len(rows),
        "queue": [dict(row) for row in rows]
    }), 200


@admin_bp.route("/api/admin/queue/<int:request_id>/approve", methods=["POST"])
@admin_user_required
def approve_request(request_id):
    data = request.get_json(silent=True) or {}
    note = (data.get("note") or "").strip()

    conn = get_db_connection()
    req = conn.execute("SELECT * FROM authorization_requests WHERE id = ?", (request_id,)).fetchone()

    if req is None:
        conn.close()
        return jsonify({"error": "Authorization request not found"}), 404

    if req["decision"] not in ("manual_queue", "auto_rejected"):
        conn.close()
        return jsonify({"error": f"Request is already decided ({req['decision']}); cannot re-approve here."}), 409

    try:
        whitelisted = whitelist_authorized_target(conn, req["target"], req["user_id"], request_id)
    except WhitelistError as exc:
        conn.close()
        return jsonify({"error": str(exc)}), 422

    expires_at = datetime.utcnow() + timedelta(days=WHITELIST_VALIDITY_DAYS)

    conn.execute(
        "UPDATE authorization_requests SET decision = 'admin_approved', decided_at = CURRENT_TIMESTAMP, expires_at = ? WHERE id = ?",
        (expires_at.isoformat(), request_id),
    )
    conn.commit()
    conn.close()

    log_audit_event(
        "authorization_decision", user_id=req["user_id"], target=req["target"],
        decision="admin_approved",
        reason=note or "Manually approved by admin",
        decided_by=f"admin:{session['user_id']}",
    )

    return jsonify({
        "message": "Request approved and target whitelisted.",
        "whitelisted": whitelisted,
        "expires_at": expires_at.isoformat(),
    }), 200


@admin_bp.route("/api/admin/queue/<int:request_id>/reject", methods=["POST"])
@admin_user_required
def reject_request(request_id):
    data = request.get_json(silent=True) or {}
    note = (data.get("note") or "").strip()

    if not note:
        return jsonify({"error": "A reason is required when rejecting a request"}), 400

    conn = get_db_connection()
    req = conn.execute("SELECT * FROM authorization_requests WHERE id = ?", (request_id,)).fetchone()

    if req is None:
        conn.close()
        return jsonify({"error": "Authorization request not found"}), 404

    if req["decision"] not in ("manual_queue", "pending"):
        conn.close()
        return jsonify({"error": f"Request is already decided ({req['decision']}); only queued requests can be rejected here."}), 409

    conn.execute(
        "UPDATE authorization_requests SET decision = 'admin_rejected', decided_at = CURRENT_TIMESTAMP WHERE id = ?",
        (request_id,),
    )
    conn.commit()
    conn.close()

    log_audit_event(
        "authorization_decision", user_id=req["user_id"], target=req["target"],
        decision="admin_rejected", reason=note, decided_by=f"admin:{session['user_id']}",
    )

    from anomaly_engine import check_repeated_rejections
    check_repeated_rejections(req["user_id"])

    return jsonify({"message": "Request rejected."}), 200



@admin_bp.route("/api/admin/email-change-requests", methods=["GET"])
@admin_user_required
def list_email_change_requests():
    """m9w: pending email-change requests for admin review."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT ecr.id, ecr.user_id, u.full_name, ecr.current_email, ecr.requested_email,
               ecr.status, ecr.reason, ecr.created_at, ecr.decided_at
        FROM email_change_requests ecr
        JOIN users u ON u.id = ecr.user_id
        WHERE ecr.status = 'pending'
        ORDER BY ecr.created_at ASC
        """
    ).fetchall()
    conn.close()
    return jsonify({"pending_count": len(rows), "queue": [dict(row) for row in rows]}), 200


@admin_bp.route("/api/admin/email-change-requests/<int:request_id>/approve", methods=["POST"])
@admin_user_required
def approve_email_change_request(request_id):
    data = request.get_json(silent=True) or {}
    note = (data.get("note") or "").strip()

    conn = get_db_connection()
    req = conn.execute("SELECT * FROM email_change_requests WHERE id = ?", (request_id,)).fetchone()

    if req is None:
        conn.close()
        return jsonify({"error": "Email change request not found"}), 404

    if req["status"] != "pending":
        conn.close()
        return jsonify({"error": f"Request is already decided ({req['status']})"}), 409

    clash = conn.execute("SELECT id FROM users WHERE email = ? AND id != ?",
                         (req["requested_email"], req["user_id"])).fetchone()
    if clash:
        conn.close()
        return jsonify({"error": "That email address has since been taken by another account"}), 409

    conn.execute("UPDATE users SET email = ? WHERE id = ?",
                (req["requested_email"], req["user_id"]))
    conn.execute(
        "UPDATE email_change_requests SET status = 'approved', decided_at = CURRENT_TIMESTAMP, "
        "decided_by_admin_id = ? WHERE id = ?",
        (session["user_id"], request_id),
    )
    conn.commit()
    conn.close()

    log_audit_event(
        "email_change_decision", user_id=req["user_id"],
        decision="approved",
        reason=note or f"Email changed from {req['current_email']} to {req['requested_email']}",
        decided_by=f"admin:{session['user_id']}",
    )

    return jsonify({
        "message": "Email change approved and applied.",
        "new_email": req["requested_email"],
    }), 200


@admin_bp.route("/api/admin/email-change-requests/<int:request_id>/reject", methods=["POST"])
@admin_user_required
def reject_email_change_request(request_id):
    data = request.get_json(silent=True) or {}
    note = (data.get("note") or "").strip()

    if not note:
        return jsonify({"error": "A reason is required when rejecting a request"}), 400

    conn = get_db_connection()
    req = conn.execute("SELECT * FROM email_change_requests WHERE id = ?", (request_id,)).fetchone()

    if req is None:
        conn.close()
        return jsonify({"error": "Email change request not found"}), 404

    if req["status"] != "pending":
        conn.close()
        return jsonify({"error": f"Request is already decided ({req['status']})"}), 409

    conn.execute(
        "UPDATE email_change_requests SET status = 'rejected', decided_at = CURRENT_TIMESTAMP, "
        "decided_by_admin_id = ? WHERE id = ?",
        (session["user_id"], request_id),
    )
    conn.commit()
    conn.close()

    log_audit_event(
        "email_change_decision", user_id=req["user_id"],
        decision="rejected", reason=note,
        decided_by=f"admin:{session['user_id']}",
    )

    return jsonify({"message": "Email change request rejected."}), 200

@admin_bp.route("/api/admin/users", methods=["GET"])
@admin_user_required
def list_users():
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, full_name, email, organization, purpose, email_verified, account_status, trust_score, is_admin, role, manager_id, created_at, last_login FROM users ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows]), 200


@admin_bp.route("/api/admin/users/<int:user_id>/suspend", methods=["POST"])
@admin_user_required
def suspend_user(user_id):
    if user_id == session["user_id"]:
        return jsonify({"error": "You cannot suspend or ban your own account."}), 400
    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or "").strip() or "No reason provided"

    conn = get_db_connection()
    conn.execute("UPDATE users SET account_status = 'suspended' WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    log_audit_event("user_suspended", user_id=user_id, reason=reason, decided_by=f"admin:{session['user_id']}")
    return jsonify({"message": "User suspended."}), 200


@admin_bp.route("/api/admin/users/<int:user_id>/ban", methods=["POST"])
@admin_user_required
def ban_user(user_id):
    if user_id == session["user_id"]:
        return jsonify({"error": "You cannot suspend or ban your own account."}), 400
    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or "").strip() or "No reason provided"

    conn = get_db_connection()
    conn.execute("UPDATE users SET account_status = 'banned' WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    log_audit_event("user_banned", user_id=user_id, reason=reason, decided_by=f"admin:{session['user_id']}")
    return jsonify({"message": "User banned."}), 200


@admin_bp.route("/api/admin/users/<int:user_id>/reactivate", methods=["POST"])
@admin_user_required
def reactivate_user(user_id):
    conn = get_db_connection()
    conn.execute("UPDATE users SET account_status = 'active' WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    log_audit_event("user_reactivated", user_id=user_id, decided_by=f"admin:{session['user_id']}")
    return jsonify({"message": "User reactivated."}), 200


@admin_bp.route("/api/admin/killswitch/activate", methods=["POST"])
@admin_user_required
def activate_kill_switch():
    data = request.get_json(silent=True) or {}
    reason = (data.get("reason") or "").strip() or "No reason provided"

    conn = get_db_connection()
    conn.execute(
        """
        UPDATE platform_settings
        SET kill_switch_active = 1, kill_switch_reason = ?,
            kill_switch_activated_by = ?, kill_switch_activated_at = CURRENT_TIMESTAMP
        WHERE id = 1
        """,
        (reason, f"admin:{session['user_id']}"),
    )
    conn.commit()
    conn.close()

    log_audit_event("kill_switch_activated", reason=reason, decided_by=f"admin:{session['user_id']}")
    return jsonify({"message": "Kill switch ACTIVATED. All non-admin actions are now blocked."}), 200


@admin_bp.route("/api/admin/killswitch/deactivate", methods=["POST"])
@admin_user_required
def deactivate_kill_switch():
    conn = get_db_connection()
    conn.execute(
        "UPDATE platform_settings SET kill_switch_active = 0, kill_switch_reason = NULL WHERE id = 1"
    )
    conn.commit()
    conn.close()

    log_audit_event("kill_switch_deactivated", decided_by=f"admin:{session['user_id']}")
    return jsonify({"message": "Kill switch DEACTIVATED. Platform resumed."}), 200


@admin_bp.route("/api/admin/killswitch/status", methods=["GET"])
@admin_user_required
def kill_switch_status():
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM platform_settings WHERE id = 1").fetchone()
    conn.close()
    return jsonify(dict(row)), 200


@admin_bp.route("/api/admin/audit-log", methods=["GET"])
@admin_user_required
def view_audit_log():
    limit = request.args.get("limit", default=100, type=int)
    limit = max(1, min(limit, 500))

    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows]), 200
