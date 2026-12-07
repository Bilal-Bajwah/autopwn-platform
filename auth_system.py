"""
Authentication system for AutoPwn Platform.
Provides registration, login, logout, and email verification
as a self-contained Flask Blueprint. Works with the users and
verification_tokens tables created by setup.py (see schema.sql).
"""

import sqlite3
import os
import re
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Blueprint, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from rbac import admin_user_required

auth_bp = Blueprint("auth", __name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database", "autopwn.db")

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VERIFICATION_TOKEN_EXPIRY_HOURS = 24
MIN_PASSWORD_LENGTH = 10


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def is_strong_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters long"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one digit"
    return True, "OK"


def log_audit_event(event_type, user_id=None, target=None, decision=None, reason=None, decided_by="system"):
    conn = get_db_connection()
    conn.execute(
        """
        INSERT INTO audit_log (event_type, user_id, target, decision, reason, decided_by)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (event_type, user_id, target, decision, reason, decided_by),
    )
    conn.commit()
    conn.close()


def generate_verification_token(user_id, purpose="account_email", target_ref=None, expiry_hours=VERIFICATION_TOKEN_EXPIRY_HOURS):
    token = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(hours=expiry_hours)

    conn = get_db_connection()
    conn.execute(
        """
        INSERT INTO verification_tokens (user_id, token, purpose, target_ref, expires_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, token, purpose, target_ref, expires_at),
    )
    conn.commit()
    conn.close()
    return token


def send_verification_email(email, token):
    """
    m9v: sends through notifier.py (SMTP when configured, console
    otherwise), same delivery path as send_temp_password_email /
    send_password_reset_email. The base URL is configurable via
    AUTOPWN_BASE_URL (defaults to localhost for local dev).
    """
    base_url = os.environ.get("AUTOPWN_BASE_URL", "http://127.0.0.1:5000")
    verification_link = f"{base_url}/api/verify-email/{token}"
    body = "\n".join([
        "Please confirm this email address for your AutoPwn account.",
        "",
        "Verification link: " + verification_link,
        "",
        "This link expires in 24 hours.",
    ])
    _deliver_mail(email, "Verify your AutoPwn email", body, "auth_email_verify")


import os as _os
import threading as _threading
import time as _time

_reset_lock = _threading.Lock()
_reset_hits = {}


def _reset_limits():
    """Returns (max requests per e-mail, window in seconds) from the environment."""
    try:
        maximum = max(1, int(_os.environ.get("AUTOPWN_RESET_RATE_MAX", "5")))
    except ValueError:
        maximum = 5
    try:
        window = max(60, int(_os.environ.get("AUTOPWN_RESET_RATE_WINDOW", "3600")))
    except ValueError:
        window = 3600
    return maximum, window


def _reset_rate_clear():
    with _reset_lock:
        _reset_hits.clear()


def _reset_rate_limited(email):
    """
    True when this e-mail (or this client IP) asked for too many reset links
    inside the window. The caller still answers with the generic message, so
    an attacker cannot tell a throttled request from a normal one.
    """
    from flask import request
    maximum, window = _reset_limits()
    now = _time.time()
    ip = request.remote_addr or "unknown"
    keys = (("email", email, maximum), ("ip", ip, maximum * 4))
    with _reset_lock:
        for kind, value, cap in keys:
            hits = [t for t in _reset_hits.get((kind, value), []) if now - t < window]
            _reset_hits[(kind, value)] = hits
            if len(hits) >= cap:
                return True
        for kind, value, cap in keys:
            _reset_hits[(kind, value)].append(now)
    return False


def _public_base_url():
    base = (_os.environ.get("AUTOPWN_BASE_URL") or "").strip().rstrip("/")
    return base or "http://127.0.0.1:5000"


def _deliver_mail(to_addr, subject, body, kind):
    """
    Sends through notifier.py (SMTP when configured, console otherwise).
    If the notifier itself fails, the message is printed to the console so a
    reset link or temporary password is never lost during development.
    """
    try:
        import notifier
        result = notifier.send_email(to_addr, subject, body, kind=kind)
        status = (result or {}).get("status")
        if status in ("suppressed", "invalid"):
            print("[EMAIL - not delivered (%s)] To: %s | Subject: %s\n%s"
                  % (status, to_addr, subject, body))
    except Exception as exc:
        print("[EMAIL - notifier failed: %s] To: %s | Subject: %s\n%s"
              % (type(exc).__name__, to_addr, subject, body))


def send_password_reset_email(email, token):
    """E-mails the password reset link (valid 1 hour, single use)."""
    link = "%s/api/reset-password/%s" % (_public_base_url(), token)
    body = "\n".join([
        "We received a request to reset the password of your AutoPwn account.",
        "",
        "Open this link to choose a new password. It expires in 1 hour and can be used once.",
        "Link: " + link,
        "",
        "If you did not request this, ignore this e-mail. Your password stays unchanged.",
    ])
    _deliver_mail(email, "AutoPwn password reset", body, "auth_reset")


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required. Please log in."}), 401
        conn = get_db_connection()
        try:
            row = conn.execute("SELECT account_status FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        finally:
            conn.close()
        if row is None or row["account_status"] in ("suspended", "banned"):
            session.clear()
            return jsonify({"error": "Authentication required. Please log in."}), 401
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required. Please log in."}), 401
        if not session.get("is_admin"):
            log_audit_event("unauthorized_admin_attempt", user_id=session["user_id"],
                             reason=f"Non-admin user tried to access {request.path}", decided_by="system")
            return jsonify({"error": "Admin privileges required for this action."}), 403
        return f(*args, **kwargs)
    return decorated


VALID_ROLES = ("admin", "senior_offensive", "junior_offensive",
               "senior_defensive", "junior_defensive")


def role_required(*allowed_roles):
    """
    Decorator factory for Red Team / Blue Team RBAC.
    Usage: @role_required("senior_offensive", "admin")
    Admins always pass this check regardless of allowed_roles,
    since Admin oversees both teams.
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "user_id" not in session:
                return jsonify({"error": "Authentication required. Please log in."}), 401
            user_role = session.get("role")
            if session.get("is_admin") or user_role in allowed_roles:
                return f(*args, **kwargs)
            log_audit_event("unauthorized_role_attempt", user_id=session["user_id"],
                             reason=f"Role '{user_role}' tried to access {request.path} "
                                    f"(requires one of {allowed_roles})", decided_by="system")
            return jsonify({"error": f"This action requires one of these roles: {', '.join(allowed_roles)}."}), 403
        return decorated
    return decorator


def generate_temp_password():
    """Generates a secure, random temporary password for admin-created accounts."""
    import string
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    return "".join(secrets.choice(alphabet) for _ in range(14))


def send_temp_password_email(email, temp_password):
    """
    Sends the temporary password of a new admin-created account through
    notifier.py (SMTP when configured, console otherwise).
    """
    body = "\n".join([
        "An AutoPwn account has been created for you.",
        "",
        "Temporary password: " + temp_password,
        "",
        "You must change this password the first time you sign in.",
    ])
    _deliver_mail(email, "Your AutoPwn account", body, "auth_temp_password")


@auth_bp.route("/api/admin/create-user", methods=["POST"])
@admin_user_required
def admin_create_user():
    """
    Admin-only account creation. No public self-registration exists
    anymore (white-hat policy: single organization, internal tool only).
    Generates a temporary password that must be changed on first login.
    """
    data = request.get_json(silent=True) or {}

    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    phone = (data.get("phone") or "").strip()
    organization = (data.get("organization") or "").strip()
    purpose = data.get("purpose", "company")
    role = data.get("role", "junior_offensive")
    manager_id = data.get("manager_id")
    is_admin_flag = 1 if role == "admin" else 0

    if not full_name or len(full_name) < 2:
        return jsonify({"error": "Full name is required"}), 400

    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "A valid email address is required"}), 400

    if purpose not in ("personal", "academic", "company", "client"):
        return jsonify({"error": "Purpose must be one of: personal, academic, company, client"}), 400

    if role not in VALID_ROLES:
        return jsonify({"error": f"Role must be one of: {', '.join(VALID_ROLES)}"}), 400

    junior_roles = ("junior_offensive", "junior_defensive")
    if role == "admin":
        return jsonify({"error": "Only one administrator account is allowed"}), 400
    if manager_id is not None and (isinstance(manager_id, bool) or not isinstance(manager_id, int)):
        return jsonify({"error": "manager_id must be a number"}), 400
    if role in junior_roles and manager_id is None:
        return jsonify({"error": "A supervisor (manager_id) is required for junior accounts"}), 400
    if role not in junior_roles and manager_id is not None:
        return jsonify({"error": "Only junior accounts can have a supervisor"}), 400

    conn = get_db_connection()

    if manager_id is not None:
        manager = conn.execute("SELECT role FROM users WHERE id = ?", (manager_id,)).fetchone()
        if manager is None:
            conn.close()
            return jsonify({"error": f"manager_id {manager_id} does not exist"}), 400
        expected_manager_role = "senior_offensive" if role == "junior_offensive" else                                  "senior_defensive" if role == "junior_defensive" else None
        if expected_manager_role and manager["role"] != expected_manager_role:
            conn.close()
            return jsonify({"error": f"manager_id must belong to a '{expected_manager_role}' user "
                                      f"for a '{role}' account"}), 400

    existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "An account with this email already exists"}), 409

    temp_password = generate_temp_password()
    password_hash = generate_password_hash(temp_password)

    cursor = conn.execute(
        """
        INSERT INTO users
            (full_name, email, phone, password_hash, organization, purpose,
             email_verified, account_status, must_change_password, created_by_admin_id,
             is_admin, role, manager_id)
        VALUES (?, ?, ?, ?, ?, ?, 1, 'active', 1, ?, ?, ?, ?)
        """,
        (full_name, email, phone, password_hash, organization, purpose,
         session["user_id"], is_admin_flag, role, manager_id),
    )
    user_id = cursor.lastrowid
    conn.commit()
    conn.close()

    send_temp_password_email(email, temp_password)

    log_audit_event("account_created_by_admin", user_id=user_id, decided_by=str(session["user_id"]),
                     reason=f"Account created by admin for {email}")

    return jsonify({
        "message": "User created successfully. Temporary password sent (see server console in dev mode).",
        "user_id": user_id
    }), 201


@auth_bp.route("/api/verify-email/<token>", methods=["GET"])
def verify_email(token):
    conn = get_db_connection()
    row = conn.execute(
        """
        SELECT id, user_id, expires_at, used_at FROM verification_tokens
        WHERE token = ? AND purpose = 'account_email'
        """,
        (token,),
    ).fetchone()

    if row is None:
        conn.close()
        return jsonify({"error": "Invalid verification token"}), 400

    if row["used_at"] is not None:
        conn.close()
        return jsonify({"error": "This verification link has already been used"}), 400

    if datetime.utcnow() > datetime.fromisoformat(row["expires_at"]):
        conn.close()
        return jsonify({"error": "This verification link has expired. Please register again or request a new link."}), 400

    conn.execute("UPDATE verification_tokens SET used_at = CURRENT_TIMESTAMP WHERE id = ?", (row["id"],))
    conn.execute(
        "UPDATE users SET email_verified = 1, account_status = 'active' WHERE id = ?",
        (row["user_id"],),
    )
    conn.commit()
    conn.close()

    log_audit_event("email_verified", user_id=row["user_id"], decided_by="system",
                     reason="Email ownership confirmed via token link")

    return jsonify({"message": "Email verified successfully. You can now log in."}), 200


@auth_bp.route("/api/account/request-email-change", methods=["POST"])
def request_email_change():
    """
    m9v: a logged-in user requests to change their account email. This
    does NOT change the email directly -- it creates a pending request
    that an admin must review and approve, exactly like the existing
    authorization_requests workflow for target scanning. Rate-limited
    to one pending request per user at a time.
    """
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "Not logged in"}), 401

    data = request.get_json(silent=True) or {}
    new_email = (data.get("new_email") or "").strip().lower()
    reason = (data.get("reason") or "").strip()

    if not EMAIL_REGEX.match(new_email):
        return jsonify({"error": "A valid email address is required"}), 400

    conn = get_db_connection()
    user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        conn.close()
        return jsonify({"error": "User not found"}), 404

    if new_email == user["email"]:
        conn.close()
        return jsonify({"error": "That is already your current email address"}), 400

    existing_user = conn.execute("SELECT id FROM users WHERE email = ?", (new_email,)).fetchone()
    if existing_user:
        conn.close()
        return jsonify({"error": "That email address is already in use"}), 409

    pending = conn.execute(
        "SELECT id FROM email_change_requests WHERE user_id = ? AND status = 'pending'",
        (user_id,),
    ).fetchone()
    if pending:
        conn.close()
        return jsonify({"error": "You already have a pending email-change request"}), 409

    cursor = conn.execute(
        """
        INSERT INTO email_change_requests (user_id, current_email, requested_email, reason)
        VALUES (?, ?, ?, ?)
        """,
        (user_id, user["email"], new_email, reason or None),
    )
    conn.commit()
    request_id = cursor.lastrowid
    conn.close()

    log_audit_event("email_change_requested", user_id=user_id, decided_by="user",
                     reason=f"Requested change to {new_email}")

    return jsonify({
        "message": "Email change request submitted. An administrator must approve it before it takes effect.",
        "request_id": request_id,
    }), 201


@auth_bp.route("/api/account/email-change-requests", methods=["GET"])
def my_email_change_requests():
    """m9v: lets the logged-in user see the status of their own request(s)."""
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "Not logged in"}), 401

    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT id, current_email, requested_email, status, reason, created_at, decided_at
        FROM email_change_requests WHERE user_id = ? ORDER BY created_at DESC
        """,
        (user_id,),
    ).fetchall()
    conn.close()
    return jsonify({"requests": [dict(r) for r in rows]}), 200


@auth_bp.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    from two_factor import login_throttled, login_record_failure, login_clear, is_enabled, begin_challenge
    if login_throttled(email):
        conn.close()
        return jsonify({"error": "Too many failed sign-in attempts. Please try again later."}), 429

    if user is None or not check_password_hash(user["password_hash"], password):
        conn.close()
        if login_record_failure(email):
            log_audit_event("login_blocked", reason=f"Sign-in locked after repeated failures for email: {email}", decided_by="system")
        log_audit_event("login_failed", reason=f"Failed login attempt for email: {email}", decided_by="system")
        return jsonify({"error": "Invalid email or password"}), 401

    if not user["email_verified"]:
        conn.close()
        return jsonify({"error": "Please verify your email before logging in"}), 403

    if user["account_status"] in ("suspended", "banned"):
        conn.close()
        log_audit_event("login_blocked", user_id=user["id"],
                         reason=f"Login blocked, account status: {user['account_status']}", decided_by="system")
        return jsonify({"error": f"Account is {user['account_status']}. Contact admin."}), 403

    login_clear(email)
    if is_enabled(user["id"]):
        conn.close()
        begin_challenge(user["id"])
        log_audit_event("two_factor_challenge_started", user_id=user["id"], decided_by="system")
        return jsonify({"two_factor_required": True, "message": "Enter the 6 digit code from your authenticator app."}), 200

    conn.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user["id"],))
    conn.commit()
    conn.close()

    session.clear()
    session["user_id"] = user["id"]
    session["email"] = user["email"]
    session["is_admin"] = bool(user["is_admin"]) if "is_admin" in user.keys() else False
    session["role"] = user["role"] if "role" in user.keys() else None

    log_audit_event("login_success", user_id=user["id"], decided_by="system")

    must_change = bool(user["must_change_password"]) if "must_change_password" in user.keys() else False

    return jsonify({
        "message": "Login successful",
        "must_change_password": must_change,
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "trust_score": user["trust_score"],
            "account_status": user["account_status"],
            "is_admin": session["is_admin"],
            "role": session["role"]
        }
    }), 200


@auth_bp.route("/api/logout", methods=["POST"])
@login_required
def logout():
    user_id = session.get("user_id")
    session.clear()
    log_audit_event("logout", user_id=user_id, decided_by="system")
    return jsonify({"message": "Logged out successfully"}), 200


@auth_bp.route("/api/me", methods=["GET"])
@login_required
def me():
    conn = get_db_connection()
    user = conn.execute(
        "SELECT id, full_name, email, trust_score, account_status, created_at, is_admin, role, manager_id, must_change_password FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    conn.close()

    return jsonify(dict(user)), 200


@auth_bp.route("/api/forgot-password", methods=["POST"])
def forgot_password():
    """
    Public endpoint: user submits their email, and if an account exists,
    a time-limited (1 hour) password reset link is sent. Always returns
    the same generic message regardless of whether the email exists, to
    avoid leaking which emails are registered.
    """
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    generic_response = jsonify({
        "message": "If an account with that email exists, a password reset link has been sent."
    }), 200

    if not EMAIL_REGEX.match(email):
        return generic_response

    conn = get_db_connection()
    user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()

    if user is None:
        return generic_response

    if _reset_rate_limited(email):
        try:
            log_audit_event("password_reset_throttled", user_id=user["id"], decided_by="system",
                            reason="Too many reset requests; no e-mail was sent")
        except Exception:
            pass
        return generic_response

    token = generate_verification_token(user["id"], purpose="password_reset", expiry_hours=1)
    send_password_reset_email(email, token)

    log_audit_event("password_reset_requested", user_id=user["id"], decided_by="system",
                     reason=f"Password reset link requested for {email}")

    return generic_response


@auth_bp.route("/api/reset-password/<token>", methods=["GET"])
def reset_password_link(token):
    """
    Target of the link in the reset e-mail. It only forwards the browser to the
    single-page app, which shows the "choose a new password" screen. The token
    is validated when the new password is submitted (POST), never here.
    """
    from flask import redirect
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", token or ""):
        return jsonify({"error": "Invalid or unknown reset link."}), 400
    response = redirect("/dashboard#reset=" + token, code=302)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@auth_bp.route("/api/reset-password/<token>", methods=["POST"])
def reset_password(token):
    """
    Consumes a password_reset token and sets a new password.
    Token is single-use (marked used_at) and expires after 1 hour.
    """
    data = request.get_json(silent=True) or {}
    new_password = data.get("new_password") or ""

    conn = get_db_connection()
    row = conn.execute(
        """
        SELECT * FROM verification_tokens
        WHERE token = ? AND purpose = 'password_reset'
        """,
        (token,),
    ).fetchone()

    if row is None:
        conn.close()
        return jsonify({"error": "Invalid or unknown reset link."}), 400

    if row["used_at"] is not None:
        conn.close()
        return jsonify({"error": "This reset link has already been used."}), 400

    if datetime.utcnow() > datetime.fromisoformat(str(row["expires_at"])):
        conn.close()
        return jsonify({"error": "This reset link has expired. Please request a new one."}), 400

    strong, reason = is_strong_password(new_password)
    if not strong:
        conn.close()
        return jsonify({"error": reason}), 400

    new_hash = generate_password_hash(new_password)
    conn.execute(
        "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
        (new_hash, row["user_id"]),
    )
    conn.execute(
        "UPDATE verification_tokens SET used_at = CURRENT_TIMESTAMP WHERE id = ?",
        (row["id"],),
    )
    conn.commit()
    conn.close()

    log_audit_event("password_reset_completed", user_id=row["user_id"], decided_by="system",
                     reason="Password reset via emailed link")

    return jsonify({"message": "Password has been reset successfully. You can now log in."}), 200


@auth_bp.route("/api/change-password", methods=["POST"])
@login_required
def change_password():
    """
    Lets a logged-in user set a new password. Required after an
    admin-created account's first login (must_change_password=1),
    but also usable any time the user wants to change their password.
    """
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()

    if user is None or not check_password_hash(user["password_hash"], current_password):
        conn.close()
        return jsonify({"error": "Current password is incorrect"}), 401

    strong, reason = is_strong_password(new_password)
    if not strong:
        conn.close()
        return jsonify({"error": reason}), 400

    if check_password_hash(user["password_hash"], new_password):
        conn.close()
        return jsonify({"error": "New password must be different from the current password"}), 400

    new_hash = generate_password_hash(new_password)
    conn.execute(
        "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
        (new_hash, user["id"]),
    )
    conn.commit()
    conn.close()

    log_audit_event("password_changed", user_id=user["id"], decided_by="system",
                     reason="User changed their own password")

    return jsonify({"message": "Password changed successfully."}), 200
