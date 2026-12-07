"""
two_factor.py - Optional TOTP two-factor authentication for administrator accounts.

* Opt-in: nothing changes for an account until its administrator turns it on.
* RFC 6238 codes (6 digits, 30 seconds) that work with any authenticator app.
* A code works once (replay protection). Wrong codes lock the second step for a while.
* The secret is stored encrypted, in its own table, never next to the user row.
* Ten single-use recovery codes are shown once and stored only as hashes.
* Sign-in has two steps. The password step creates no session, only a short
  "pending" marker that opens no route.
* Also holds the throttle for failed password sign-ins.
"""
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from auth_system import get_db_connection, log_audit_event
from rbac import admin_user_required

tf_bp = Blueprint("two_factor", __name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_FILE = os.path.join(BASE_DIR, "instance", "two_factor_key")
ISSUER = "AutoPwn"
STEP_SECONDS = 30
CHALLENGE_SECONDS = 300
RECOVERY_COUNT = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS two_factor (
    user_id INTEGER PRIMARY KEY REFERENCES users(id),
    secret_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    last_step INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    recovery_hashes TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    enabled_at TIMESTAMP
)
"""


def _now():
    return time.time()


def _env_int(name, default, minimum=1):
    try:
        return max(minimum, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


def _max_code_failures():
    return _env_int("AUTOPWN_2FA_MAX_FAILURES", 5)


def _lock_seconds():
    return _env_int("AUTOPWN_2FA_LOCK_SECONDS", 900, 60)


# ---------------------------------------------------------------- encryption

def _fernet():
    configured = os.environ.get("AUTOPWN_2FA_KEY", "").strip()
    if configured:
        return Fernet(configured.encode("utf-8"))
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "r", encoding="utf-8") as handle:
            stored = handle.read().strip()
        if stored:
            os.chmod(KEY_FILE, 0o600)
            return Fernet(stored.encode("utf-8"))
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    generated = Fernet.generate_key().decode("ascii")
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(generated)
    os.chmod(KEY_FILE, 0o600)
    return Fernet(generated.encode("utf-8"))


def _encrypt(plain):
    return _fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def _decrypt(token):
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


# ---------------------------------------------------------------- database

def _db():
    conn = get_db_connection()
    conn.execute(SCHEMA)
    return conn


def _row(conn, user_id):
    return conn.execute("SELECT * FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()


def is_enabled(user_id):
    conn = _db()
    try:
        row = conn.execute("SELECT enabled FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    return bool(row and row["enabled"])


def _hashes(row):
    try:
        value = json.loads(row["recovery_hashes"] or "[]")
    except ValueError:
        return []
    return value if isinstance(value, list) else []


def _locked(row):
    return int(row["locked_until"] or 0) > int(_now())


def _register_failure(conn, user_id, row):
    """Counts one wrong code. Returns True when this failure starts a lock."""
    failures = int(row["failed_attempts"] or 0) + 1
    locked_until = 0
    if failures >= _max_code_failures():
        locked_until = int(_now()) + _lock_seconds()
        failures = 0
    conn.execute("UPDATE two_factor SET failed_attempts = ?, locked_until = ? WHERE user_id = ?",
                 (failures, locked_until, user_id))
    conn.commit()
    return locked_until > 0


# ---------------------------------------------------------------- codes

def _clean_code(value):
    return re.sub(r"[\s-]", "", str(value or ""))[:32]


def _totp_step(secret, code):
    """Returns the matching time step (one step of clock drift allowed) or None."""
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret, digits=6, interval=STEP_SECONDS)
    now_step = int(_now() // STEP_SECONDS)
    match = None
    for offset in (0, -1, 1):
        step = now_step + offset
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            match = step
    return match


def _check_totp(conn, row, code):
    """True when the code is right and was not used before. Marks it as used."""
    secret = _decrypt(row["secret_enc"])
    if secret is None:
        return False
    step = _totp_step(secret, _clean_code(code))
    if step is None:
        return False
    cursor = conn.execute(
        "UPDATE two_factor SET last_step = ? WHERE user_id = ? AND last_step < ?",
        (step, row["user_id"], step))
    return cursor.rowcount == 1


def _normalize_recovery(value):
    return re.sub(r"[\s-]", "", str(value or "")).lower()[:32]


def _check_recovery(conn, row, supplied):
    """True when the recovery code is right. The code is removed so it works once."""
    candidate = _normalize_recovery(supplied)
    if not re.fullmatch(r"[0-9a-f]{10}", candidate):
        return False
    hashes = _hashes(row)
    for index, stored in enumerate(hashes):
        if check_password_hash(stored, candidate):
            del hashes[index]
            conn.execute("UPDATE two_factor SET recovery_hashes = ? WHERE user_id = ?",
                         (json.dumps(hashes), row["user_id"]))
            return True
    return False


def _new_recovery_codes():
    codes = []
    for _ in range(RECOVERY_COUNT):
        raw = secrets.token_hex(5)
        codes.append(raw[:5] + "-" + raw[5:])
    return codes


def _hash_codes(codes):
    return json.dumps([generate_password_hash(_normalize_recovery(code)) for code in codes])


# ---------------------------------------------------------------- sign-in throttle

_login_lock = threading.Lock()
_login_hits = defaultdict(list)


def _login_limits():
    return _env_int("AUTOPWN_LOGIN_FAIL_MAX", 10), _env_int("AUTOPWN_LOGIN_FAIL_WINDOW", 900, 60)


def _login_keys(email):
    maximum, _ = _login_limits()
    ip = request.remote_addr or "unknown"
    return (("email", (email or "").strip().lower(), maximum), ("ip", ip, maximum * 4))


def login_throttled(email):
    _, window = _login_limits()
    now = time.time()
    with _login_lock:
        for kind, value, cap in _login_keys(email):
            hits = [t for t in _login_hits.get((kind, value), []) if now - t < window]
            _login_hits[(kind, value)] = hits
            if len(hits) >= cap:
                return True
    return False


def login_record_failure(email):
    """Counts one failed sign-in. Returns True when this failure starts a lock on the e-mail."""
    _, window = _login_limits()
    now = time.time()
    started = False
    with _login_lock:
        for kind, value, cap in _login_keys(email):
            hits = [t for t in _login_hits.get((kind, value), []) if now - t < window]
            hits.append(now)
            _login_hits[(kind, value)] = hits
            if kind == "email" and len(hits) == cap:
                started = True
        if len(_login_hits) > 5000:
            for key in [k for k, v in _login_hits.items() if not v or now - v[-1] >= window]:
                del _login_hits[key]
    return started


def login_clear(email):
    with _login_lock:
        _login_hits.pop(("email", (email or "").strip().lower()), None)


def login_throttle_reset():
    with _login_lock:
        _login_hits.clear()


# ---------------------------------------------------------------- sign-in, step two

def begin_challenge(user_id):
    """Called after the password was right for an account with 2FA. Creates no session."""
    session.clear()
    session["tf_pending_user"] = int(user_id)
    session["tf_pending_until"] = int(_now()) + CHALLENGE_SECONDS


def _pending_user():
    user_id = session.get("tf_pending_user")
    until = session.get("tf_pending_until")
    if not isinstance(user_id, int) or not isinstance(until, int):
        return None
    if int(_now()) > until:
        session.pop("tf_pending_user", None)
        session.pop("tf_pending_until", None)
        return None
    return user_id


def _finish_login(user):
    conn = get_db_connection()
    try:
        conn.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user["id"],))
        conn.commit()
    finally:
        conn.close()
    session.clear()
    session["user_id"] = user["id"]
    session["email"] = user["email"]
    session["is_admin"] = bool(user["is_admin"])
    session["role"] = user["role"]
    log_audit_event("login_success", user_id=user["id"], decided_by="system")
    return jsonify({
        "message": "Login successful",
        "must_change_password": bool(user["must_change_password"]),
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "trust_score": user["trust_score"],
            "account_status": user["account_status"],
            "is_admin": session["is_admin"],
            "role": session["role"],
        },
    }), 200


@tf_bp.route("/api/login/2fa", methods=["POST"])
def login_second_factor():
    user_id = _pending_user()
    if user_id is None:
        return jsonify({"error": "Your sign-in expired. Please sign in again."}), 401
    data = request.get_json(silent=True) or {}
    recovery = data.get("recovery_code")
    code = data.get("code")
    if not recovery and not code:
        return jsonify({"error": "Enter the 6 digit code from your authenticator app."}), 400

    ok = False
    locked = False
    used_recovery = False
    left = None
    conn = _db()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        row = _row(conn, user_id)
        if user is None or row is None or not row["enabled"]:
            session.clear()
            return jsonify({"error": "Your sign-in expired. Please sign in again."}), 401
        if user["account_status"] in ("suspended", "banned") or not user["email_verified"]:
            session.clear()
            return jsonify({"error": "This account cannot sign in."}), 403
        if _locked(row):
            return jsonify({"error": "Too many wrong codes. Try again later."}), 429
        if recovery:
            used_recovery = _check_recovery(conn, row, recovery)
            ok = used_recovery
        else:
            ok = _check_totp(conn, row, code)
        if ok:
            conn.execute("UPDATE two_factor SET failed_attempts = 0, locked_until = 0 WHERE user_id = ?",
                         (user_id,))
            conn.commit()
            if used_recovery:
                left = len(_hashes(_row(conn, user_id)))
        else:
            locked = _register_failure(conn, user_id, row)
    finally:
        conn.close()

    if not ok:
        log_audit_event("two_factor_login_failed", user_id=user_id, decided_by="system",
                         reason="Wrong second-step code")
        if locked:
            session.clear()
            log_audit_event("two_factor_login_blocked", user_id=user_id, decided_by="system",
                             reason="Second step locked after repeated wrong codes")
            return jsonify({"error": "Too many wrong codes. Try again later."}), 429
        return jsonify({"error": "That code is not correct."}), 401

    if used_recovery:
        log_audit_event("two_factor_recovery_used", user_id=user_id, decided_by="system",
                         reason="%d recovery codes left" % left)
    log_audit_event("two_factor_login_success", user_id=user_id, decided_by="system")
    return _finish_login(user)


# ---------------------------------------------------------------- administrator settings

def _confirm_password(conn, principal, password):
    """Returns an error response when the password is wrong or sign-ins are throttled, else None."""
    email = principal["email"]
    if login_throttled(email):
        return jsonify({"error": "Too many failed attempts. Try again later."}), 429
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (principal["user_id"],)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password or ""):
        if login_record_failure(email):
            log_audit_event("login_blocked", reason="Sign-in locked after repeated failures for email: " + str(email),
                             decided_by="system")
        return jsonify({"error": "Password is incorrect."}), 401
    return None


def _group(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


@tf_bp.route("/api/admin/2fa/status", methods=["GET"])
@admin_user_required
def two_factor_status():
    conn = _db()
    try:
        row = _row(conn, g.principal["user_id"])
    finally:
        conn.close()
    enabled = bool(row and row["enabled"])
    return jsonify({
        "enabled": enabled,
        "setup_pending": bool(row and not row["enabled"]),
        "recovery_codes_left": len(_hashes(row)) if enabled else 0,
        "locked": bool(row and _locked(row)),
    }), 200


@tf_bp.route("/api/admin/2fa/setup", methods=["POST"])
@admin_user_required
def two_factor_setup():
    data = request.get_json(silent=True) or {}
    principal = g.principal
    conn = _db()
    try:
        denied = _confirm_password(conn, principal, data.get("password"))
        if denied is not None:
            return denied
        row = _row(conn, principal["user_id"])
        if row is not None and row["enabled"]:
            return jsonify({"error": "Two-factor authentication is already on. Turn it off first to set it up again."}), 400
        secret = pyotp.random_base32()
        conn.execute("INSERT OR REPLACE INTO two_factor (user_id, secret_enc, enabled) VALUES (?, ?, 0)",
                     (principal["user_id"], _encrypt(secret)))
        conn.commit()
    finally:
        conn.close()
    log_audit_event("two_factor_setup_started", user_id=principal["user_id"],
                     decided_by="admin:%s" % principal["user_id"])
    uri = pyotp.TOTP(secret).provisioning_uri(name=principal["email"], issuer_name=ISSUER)
    return jsonify({
        "secret": secret,
        "secret_grouped": _group(secret),
        "otpauth_uri": uri,
        "issuer": ISSUER,
        "account": principal["email"],
    }), 200


@tf_bp.route("/api/admin/2fa/enable", methods=["POST"])
@admin_user_required
def two_factor_enable():
    data = request.get_json(silent=True) or {}
    user_id = g.principal["user_id"]
    ok = False
    codes = []
    conn = _db()
    try:
        row = _row(conn, user_id)
        if row is None or row["enabled"]:
            return jsonify({"error": "Start the setup first."}), 400
        if _locked(row):
            return jsonify({"error": "Too many wrong codes. Try again later."}), 429
        if _check_totp(conn, row, data.get("code")):
            ok = True
            codes = _new_recovery_codes()
            conn.execute(
                "UPDATE two_factor SET enabled = 1, recovery_hashes = ?, failed_attempts = 0, "
                "locked_until = 0, enabled_at = CURRENT_TIMESTAMP WHERE user_id = ?",
                (_hash_codes(codes), user_id))
            conn.commit()
        else:
            _register_failure(conn, user_id, row)
    finally:
        conn.close()
    if not ok:
        log_audit_event("two_factor_code_failed", user_id=user_id, decided_by="admin:%s" % user_id,
                         reason="Wrong code while turning 2FA on")
        return jsonify({"error": "That code is not correct. Check the clock of your phone and try again."}), 400
    log_audit_event("two_factor_enable_success", user_id=user_id, decided_by="admin:%s" % user_id)
    return jsonify({"message": "Two-factor authentication is on. Save the recovery codes now.",
                    "recovery_codes": codes}), 200


@tf_bp.route("/api/admin/2fa/disable", methods=["POST"])
@admin_user_required
def two_factor_disable():
    data = request.get_json(silent=True) or {}
    principal = g.principal
    user_id = principal["user_id"]
    ok = False
    conn = _db()
    try:
        denied = _confirm_password(conn, principal, data.get("password"))
        if denied is not None:
            return denied
        row = _row(conn, user_id)
        if row is None or not row["enabled"]:
            return jsonify({"error": "Two-factor authentication is not on."}), 400
        if _locked(row):
            return jsonify({"error": "Too many wrong codes. Try again later."}), 429
        if data.get("recovery_code"):
            ok = _check_recovery(conn, row, data.get("recovery_code"))
        else:
            ok = _check_totp(conn, row, data.get("code"))
        if ok:
            conn.execute("DELETE FROM two_factor WHERE user_id = ?", (user_id,))
            conn.commit()
        else:
            _register_failure(conn, user_id, row)
    finally:
        conn.close()
    if not ok:
        log_audit_event("two_factor_code_failed", user_id=user_id, decided_by="admin:%s" % user_id,
                         reason="Wrong code while turning 2FA off")
        return jsonify({"error": "That code is not correct."}), 401
    log_audit_event("two_factor_disable_success", user_id=user_id, decided_by="admin:%s" % user_id)
    return jsonify({"message": "Two-factor authentication is off."}), 200


@tf_bp.route("/api/admin/2fa/recovery-codes", methods=["POST"])
@admin_user_required
def two_factor_new_recovery_codes():
    data = request.get_json(silent=True) or {}
    principal = g.principal
    user_id = principal["user_id"]
    ok = False
    codes = []
    conn = _db()
    try:
        denied = _confirm_password(conn, principal, data.get("password"))
        if denied is not None:
            return denied
        row = _row(conn, user_id)
        if row is None or not row["enabled"]:
            return jsonify({"error": "Two-factor authentication is not on."}), 400
        if _locked(row):
            return jsonify({"error": "Too many wrong codes. Try again later."}), 429
        if _check_totp(conn, row, data.get("code")):
            ok = True
            codes = _new_recovery_codes()
            conn.execute("UPDATE two_factor SET recovery_hashes = ?, failed_attempts = 0, locked_until = 0 "
                         "WHERE user_id = ?", (_hash_codes(codes), user_id))
            conn.commit()
        else:
            _register_failure(conn, user_id, row)
    finally:
        conn.close()
    if not ok:
        log_audit_event("two_factor_code_failed", user_id=user_id, decided_by="admin:%s" % user_id,
                         reason="Wrong code while renewing recovery codes")
        return jsonify({"error": "That code is not correct."}), 401
    log_audit_event("two_factor_recovery_renewed_success", user_id=user_id, decided_by="admin:%s" % user_id)
    return jsonify({"message": "New recovery codes created. The old ones no longer work.",
                    "recovery_codes": codes}), 200
