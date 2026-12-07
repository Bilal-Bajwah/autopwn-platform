"""
rbac.py - Role-based access control for the AutoPwn platform.

Provides:
  * access_required(*roles): one decorator for authentication + authorization.
    - Users authenticate with their login session. Account status, role and
      password-change state are re-read from the database on every request, so
      suspensions, bans and role changes take effect immediately.
    - Automation can authenticate with the X-API-Key header, but only when a
      real key is configured through the AUTOPWN_API_KEY environment variable.
  * Data scoping helpers so users only see the scans they are allowed to see.

Admins always pass every role check. An empty role list means admin-only.
"""

import hmac
import logging
import os
from functools import wraps

from flask import g, jsonify, request, session

from database import get_connection

logger = logging.getLogger("autopwn.rbac")

ROLE_ADMIN = "admin"
OFFENSIVE_ROLES = ("senior_offensive", "junior_offensive")
DEFENSIVE_ROLES = ("senior_defensive", "junior_defensive")
SENIOR_ROLES = ("senior_offensive", "senior_defensive")
ALL_ROLES = (ROLE_ADMIN,) + OFFENSIVE_ROLES + DEFENSIVE_ROLES

# The Blue Team remediates what the Red Team finds, so defensive roles can read
# every scan. Set to False to limit them to their own and their team's scans.
DEFENSIVE_SEES_ALL_SCANS = True

_DEFAULT_API_KEY = "change-me-in-production"
_BLOCKED_STATUSES = ("suspended", "banned")


# ---------------------------------------------------------------- authentication

def _unauthenticated():
    return jsonify({"error": "Authentication required. Please log in."}), 401


def _session_principal():
    """Builds the principal for a logged-in session user from fresh DB data."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, email, role, is_admin, account_status, email_verified, "
            "must_change_password, manager_id FROM users WHERE id = ?",
            (session.get("user_id"),),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        session.clear()
        return None, _unauthenticated()
    if row["account_status"] in _BLOCKED_STATUSES:
        session.clear()
        return None, (jsonify({"error": f"Account is {row['account_status']}. Contact admin."}), 403)
    if not row["email_verified"]:
        return None, (jsonify({"error": "Please verify your email before using the platform."}), 403)
    if row["must_change_password"]:
        return None, (jsonify({
            "error": "You must change your temporary password before using the platform.",
            "must_change_password": True,
        }), 403)

    role = row["role"]
    is_admin = bool(row["is_admin"]) or role == ROLE_ADMIN
    session["role"] = role
    session["is_admin"] = is_admin

    return {
        "type": "user",
        "user_id": row["id"],
        "email": row["email"],
        "role": role,
        "is_admin": is_admin,
        "manager_id": row["manager_id"],
    }, None


def _api_key_principal():
    """Returns an automation principal when a valid, configured API key is sent."""
    supplied = request.headers.get("X-API-Key", "")
    if not supplied:
        return None
    configured = os.environ.get("AUTOPWN_API_KEY", "")
    if not configured or configured == _DEFAULT_API_KEY:
        return None
    if hmac.compare_digest(supplied.encode("utf-8"), configured.encode("utf-8")):
        return {
            "type": "api_key",
            "user_id": None,
            "email": None,
            "role": ROLE_ADMIN,
            "is_admin": True,
            "manager_id": None,
        }
    logger.warning("Invalid API key presented from %s", request.remote_addr)
    return None


def _authenticate():
    if session.get("user_id") is not None:
        return _session_principal()
    principal = _api_key_principal()
    if principal is not None:
        return principal, None
    return None, _unauthenticated()


def access_required(*allowed_roles):
    """Requires authentication and one of the allowed roles (admins always pass)."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            principal, error = _authenticate()
            if error is not None:
                return error
            g.principal = principal
            if principal["is_admin"] or principal["role"] in allowed_roles:
                return f(*args, **kwargs)
            audit_event(
                "unauthorized_role_attempt",
                f"Role '{principal['role']}' tried to access {request.method} {request.path}",
            )
            return jsonify({"error": "You do not have permission to perform this action."}), 403
        return decorated
    return decorator


# ---------------------------------------------------------------- helpers

def actor_label():
    """Identity string recorded as the actor of an action."""
    principal = getattr(g, "principal", None)
    if not principal:
        return "unknown"
    return principal["email"] or "api-key-automation"


def audit_event(event_type, reason):
    """Writes an audit log entry without ever breaking the request."""
    try:
        from auth_system import log_audit_event
        principal = getattr(g, "principal", None)
        log_audit_event(
            event_type,
            user_id=principal["user_id"] if principal else None,
            reason=reason,
            decided_by="system",
        )
    except Exception:
        logger.warning("Could not write audit event %s", event_type, exc_info=True)


# ---------------------------------------------------------------- data scoping

def _team_member_ids(manager_id):
    conn = get_connection()
    try:
        rows = conn.execute("SELECT id FROM users WHERE manager_id = ?", (manager_id,)).fetchall()
    finally:
        conn.close()
    return [row["id"] for row in rows]


def visible_owner_ids():
    """None means unrestricted; otherwise the set of user ids whose scans are visible."""
    principal = g.principal
    if principal["is_admin"] or principal["type"] == "api_key":
        return None
    role = principal["role"]
    if role in DEFENSIVE_ROLES and DEFENSIVE_SEES_ALL_SCANS:
        return None
    ids = {principal["user_id"]}
    if role in SENIOR_ROLES:
        ids.update(_team_member_ids(principal["user_id"]))
    return ids


def is_owner_visible(owner_id):
    ids = visible_owner_ids()
    return ids is None or (owner_id is not None and owner_id in ids)


def filter_scans_for_principal(scans):
    ids = visible_owner_ids()
    if ids is None:
        return scans
    return [scan for scan in scans if scan.get("user_id") in ids]


def scan_access_denied(scan_id):
    """Returns a 404 response when the scan is missing or not visible, else None."""
    conn = get_connection()
    try:
        row = conn.execute("SELECT user_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
    finally:
        conn.close()
    if row is None or not is_owner_visible(row["user_id"]):
        return jsonify({"error": f"Scan #{scan_id} not found"}), 404
    return None


def admin_user_required(f):
    """Admin only, and only through an interactive login session (API keys are not accepted)."""
    @wraps(f)
    def inner(*args, **kwargs):
        if g.principal["type"] != "user":
            return jsonify({"error": "This action requires an interactive administrator session."}), 403
        return f(*args, **kwargs)
    return access_required()(inner)


def user_access_required(*allowed_roles):
    """Like access_required, but only for interactive login sessions (API keys are not accepted)."""
    def decorator(f):
        @wraps(f)
        def inner(*args, **kwargs):
            if g.principal["type"] != "user":
                return jsonify({"error": "This action requires an interactive user session."}), 403
            return f(*args, **kwargs)
        return access_required(*allowed_roles)(inner)
    return decorator
