#!/usr/bin/env python3
"""Tests for module 6, part 7b: two-factor authentication (backend) and the sign-in throttle."""
import logging

logging.disable(logging.CRITICAL)

import os
import re
import secrets
import sqlite3
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(HERE)

import pyotp
from werkzeug.security import generate_password_hash

import admin_panel
import app as autopwn
import reset_two_factor
import two_factor as tf

EMAIL_DOMAIN = "autopwn-test.invalid"
passed = 0
failed = 0
S = {}
clock = [float(int(time.time()))]


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name + ((" " + detail) if detail else ""))


def guarded(fn):
    global failed
    try:
        fn()
    except Exception:
        failed += 1
        print("  [FAIL] section crashed: " + fn.__name__)
        traceback.print_exc()


def cleanup():
    conn = tf._db()
    try:
        ids = [r["id"] for r in conn.execute(
            "SELECT id FROM users WHERE email LIKE ?", ("tf.%@" + EMAIL_DOMAIN,)).fetchall()]
        for uid in ids:
            conn.execute("DELETE FROM two_factor WHERE user_id = ?", (uid,))
        for uid in ids:
            try:
                conn.execute("DELETE FROM users WHERE id = ?", (uid,))
            except sqlite3.IntegrityError:
                conn.execute("UPDATE users SET account_status = 'banned' WHERE id = ?", (uid,))
        conn.commit()
    finally:
        conn.close()


def make_user(key, role, is_admin):
    password = secrets.token_urlsafe(18) + "Aa1"
    email = "tf.%s@%s" % (key, EMAIL_DOMAIN)
    conn = tf._db()
    try:
        cursor = conn.execute(
            "INSERT INTO users (full_name, email, password_hash, organization, purpose, email_verified, "
            "account_status, trust_score, is_admin, must_change_password, role, manager_id) "
            "VALUES (?, ?, ?, ?, ?, 1, 'active', 50, ?, 0, ?, NULL)",
            ("TF Test " + key, email, generate_password_hash(password), "AutoPwn Test", "company",
             is_admin, role))
        conn.commit()
        return {"id": cursor.lastrowid, "email": email, "password": password}
    finally:
        conn.close()


def new_client():
    return autopwn.app.test_client()


def post(client, path, payload=None):
    autopwn._rate_store.clear()
    return client.post(path, json={} if payload is None else payload)


def get(client, path):
    autopwn._rate_store.clear()
    return client.get(path)


def data(response):
    return response.get_json(silent=True) or {}


def signin(client, user):
    return post(client, "/api/login", {"email": user["email"], "password": user["password"]})


def code_now(secret, shift=0):
    return pyotp.TOTP(secret).at(int(clock[0]) + shift)


def wrong_code(secret):
    good = {code_now(secret, s) for s in (-30, 0, 30)}
    for candidate in ("000000", "111111", "222222"):
        if candidate not in good:
            return candidate


def tf_row(user_id):
    conn = tf._db()
    try:
        return conn.execute("SELECT * FROM two_factor WHERE user_id = ?", (user_id,)).fetchone()
    finally:
        conn.close()


def audit_count(event, user_id=None, reason_like=None):
    conn = tf._db()
    try:
        if reason_like is not None:
            sql, args = "SELECT COUNT(*) AS n FROM audit_log WHERE event_type = ? AND reason LIKE ?", (event, reason_like)
        else:
            sql, args = "SELECT COUNT(*) AS n FROM audit_log WHERE event_type = ? AND user_id = ?", (event, user_id)
        return conn.execute(sql, args).fetchone()["n"]
    finally:
        conn.close()


STATUS = "/api/admin/2fa/status"
SETUP = "/api/admin/2fa/setup"
ENABLE = "/api/admin/2fa/enable"
DISABLE = "/api/admin/2fa/disable"
RECOVERY = "/api/admin/2fa/recovery-codes"
SECOND = "/api/login/2fa"


def section_default_off():
    tf.login_throttle_reset()
    admin = S["admin"]
    client = new_client()
    response = signin(client, admin)
    check("default: sign-in without 2FA works as before",
          response.status_code == 200 and "user" in data(response) and not data(response).get("two_factor_required"))
    S["client"] = client
    response = get(client, STATUS)
    check("default: the status shows 2FA is off",
          response.status_code == 200 and data(response) == {
              "enabled": False, "setup_pending": False, "recovery_codes_left": 0, "locked": False})


def section_access():
    anon = new_client()
    for method, path in (("GET", STATUS), ("POST", SETUP), ("POST", ENABLE), ("POST", DISABLE), ("POST", RECOVERY)):
        response = get(anon, path) if method == "GET" else post(anon, path)
        check("access: anonymous request to %s is rejected" % path, response.status_code == 401)
    junior = new_client()
    signin(junior, S["junior"])
    for method, path in (("GET", STATUS), ("POST", SETUP), ("POST", ENABLE), ("POST", DISABLE), ("POST", RECOVERY)):
        response = get(junior, path) if method == "GET" else post(junior, path)
        check("access: a non-administrator is refused at %s" % path, response.status_code == 403)
    check("access: the second sign-in step is public but needs a pending sign-in",
          post(anon, SECOND, {"code": "123456"}).status_code == 401)


def section_setup_and_enable():
    tf.login_throttle_reset()
    admin = S["admin"]
    client = S["client"]
    response = post(client, SETUP, {"password": "Wrong-password-1"})
    check("setup: a wrong password is refused", response.status_code == 401)
    response = post(client, SETUP, {"password": admin["password"]})
    payload = data(response)
    secret = payload.get("secret", "")
    S["secret"] = secret
    check("setup: the secret is shown once", response.status_code == 200 and re.fullmatch(r"[A-Z2-7]{32}", secret) is not None)
    check("setup: the authenticator link is given", str(payload.get("otpauth_uri", "")).startswith("otpauth://totp/"))
    row = tf_row(admin["id"])
    check("setup: the secret is stored encrypted",
          row is not None and secret not in row["secret_enc"] and tf._decrypt(row["secret_enc"]) == secret)
    check("setup: 2FA stays off until a code is confirmed", row is not None and row["enabled"] == 0)
    check("setup: the status shows a pending setup", data(get(client, STATUS)).get("setup_pending") is True)
    other = new_client()
    response = signin(other, admin)
    check("setup: sign-in is unchanged while the setup is pending", "user" in data(response))
    response = post(client, ENABLE, {"code": wrong_code(secret)})
    check("enable: a wrong code is refused", response.status_code == 400)
    response = post(client, ENABLE, {"code": code_now(secret)})
    codes = data(response).get("recovery_codes", [])
    S["codes"] = codes
    check("enable: the right code turns 2FA on", response.status_code == 200)
    check("enable: ten recovery codes are shown", len(codes) == 10 and all(re.fullmatch(r"[0-9a-f]{5}-[0-9a-f]{5}", c) for c in codes))
    row = tf_row(admin["id"])
    check("enable: the account is marked as protected", row is not None and row["enabled"] == 1)
    check("enable: the recovery codes are stored as hashes only",
          row is not None and all(c not in row["recovery_hashes"] for c in codes))
    status = data(get(client, STATUS))
    check("enable: the status shows ten codes left", status.get("enabled") is True and status.get("recovery_codes_left") == 10)
    response = post(client, SETUP, {"password": admin["password"]})
    check("enable: a second setup is refused while 2FA is on", response.status_code == 400)
    check("enable: the status exposes no secret",
          set(status.keys()) == {"enabled", "setup_pending", "recovery_codes_left", "locked"})


def section_login_flow():
    tf.login_throttle_reset()
    admin, secret = S["admin"], S["secret"]
    client = new_client()
    response = signin(client, admin)
    payload = data(response)
    check("login: the password step asks for a code and gives no user",
          response.status_code == 200 and payload.get("two_factor_required") is True and "user" not in payload)
    check("login: no session exists after the password step", get(client, "/api/me").status_code == 401)
    check("login: an administrator route stays closed after the password step",
          get(client, "/api/admin/killswitch/status").status_code == 401)
    check("login: a wrong code is refused", post(client, SECOND, {"code": wrong_code(secret)}).status_code == 401)
    check("login: a code that was already used is refused (replay)",
          post(client, SECOND, {"code": code_now(secret)}).status_code == 401)
    clock[0] += 30
    response = post(client, SECOND, {"code": code_now(secret)})
    check("login: a fresh code completes the sign-in", response.status_code == 200 and "user" in data(response))
    check("login: the session works afterwards", get(client, "/api/me").status_code == 200)
    check("login: the administrator routes open after the second step",
          get(client, "/api/admin/killswitch/status").status_code == 200)

    client = new_client()
    signin(client, admin)
    check("login: a used code cannot start another sign-in",
          post(client, SECOND, {"code": code_now(secret)}).status_code == 401)

    client = new_client()
    signin(client, admin)
    clock[0] += 301
    response = post(client, SECOND, {"code": code_now(secret)})
    check("login: a pending sign-in expires after five minutes",
          response.status_code == 401 and "expired" in str(data(response).get("error", "")))

    clock[0] += 90
    client = new_client()
    signin(client, admin)
    check("login: a code from far away in time is refused", post(client, SECOND, {"code": code_now(secret, -150)}).status_code == 401)
    check("login: one step of clock drift is tolerated", post(client, SECOND, {"code": code_now(secret, -30)}).status_code == 200)
    check("login: the success is written to the audit log", audit_count("two_factor_login_success", S["admin"]["id"]) >= 2)


def section_lockout():
    tf.login_throttle_reset()
    admin, secret = S["admin"], S["secret"]
    clock[0] += 60
    client = new_client()
    signin(client, admin)
    statuses = [post(client, SECOND, {"code": wrong_code(secret)}).status_code for _ in range(5)]
    check("lockout: four wrong codes give 401 and the fifth locks", statuses == [401, 401, 401, 401, 429])
    check("lockout: the pending sign-in is dropped by the lock",
          post(client, SECOND, {"code": code_now(secret)}).status_code == 401)
    client = new_client()
    signin(client, admin)
    check("lockout: even the right code is refused while locked",
          post(client, SECOND, {"code": code_now(secret)}).status_code == 429)
    check("lockout: the lock is written to the audit log", audit_count("two_factor_login_blocked", admin["id"]) >= 1)
    clock[0] += 901
    client = new_client()
    signin(client, admin)
    check("lockout: the right code works again after the lock time",
          post(client, SECOND, {"code": code_now(secret)}).status_code == 200)
    row = tf_row(admin["id"])
    check("lockout: the counters are cleared after a success",
          row is not None and row["failed_attempts"] == 0 and row["locked_until"] == 0)


def section_recovery():
    tf.login_throttle_reset()
    admin, secret, codes = S["admin"], S["secret"], S["codes"]
    clock[0] += 30
    client = new_client()
    signin(client, admin)
    response = post(client, SECOND, {"recovery_code": codes[0]})
    check("recovery: a recovery code completes the sign-in", response.status_code == 200 and "user" in data(response))
    check("recovery: nine codes are left", data(get(client, STATUS)).get("recovery_codes_left") == 9)
    other = new_client()
    signin(other, admin)
    check("recovery: a recovery code works only once", post(other, SECOND, {"recovery_code": codes[0]}).status_code == 401)
    other = new_client()
    signin(other, admin)
    spaced = codes[1].upper().replace("-", " ")
    check("recovery: capital letters and spaces are accepted", post(other, SECOND, {"recovery_code": spaced}).status_code == 200)
    check("recovery: the use is written to the audit log", audit_count("two_factor_recovery_used", admin["id"]) >= 2)
    S["authed"] = other

    client = S["authed"]
    check("recovery: new codes need the password",
          post(client, RECOVERY, {"password": "Wrong-password-1", "code": code_now(secret)}).status_code == 401)
    clock[0] += 30
    check("recovery: new codes need a right code",
          post(client, RECOVERY, {"password": admin["password"], "code": wrong_code(secret)}).status_code == 401)
    response = post(client, RECOVERY, {"password": admin["password"], "code": code_now(secret)})
    fresh = data(response).get("recovery_codes", [])
    check("recovery: ten new codes are created", response.status_code == 200 and len(fresh) == 10)
    other = new_client()
    signin(other, admin)
    check("recovery: an old code stops working", post(other, SECOND, {"recovery_code": codes[2]}).status_code == 401)
    check("recovery: a new code works", post(other, SECOND, {"recovery_code": fresh[0]}).status_code == 200)
    S["authed"] = other


def section_disable():
    tf.login_throttle_reset()
    admin, secret = S["admin"], S["secret"]
    client = S["authed"]
    check("disable: a wrong password is refused",
          post(client, DISABLE, {"password": "Wrong-password-1", "code": code_now(secret)}).status_code == 401)
    check("disable: a wrong code is refused",
          post(client, DISABLE, {"password": admin["password"], "code": wrong_code(secret)}).status_code == 401)
    clock[0] += 30
    response = post(client, DISABLE, {"password": admin["password"], "code": code_now(secret)})
    check("disable: password and code turn 2FA off", response.status_code == 200)
    check("disable: the status shows 2FA is off", data(get(client, STATUS)).get("enabled") is False)
    check("disable: the settings row is removed", tf_row(admin["id"]) is None)
    response = signin(new_client(), admin)
    check("disable: sign-in is a single step again", "user" in data(response) and not data(response).get("two_factor_required"))
    check("disable: the change is written to the audit log", audit_count("two_factor_disable_success", admin["id"]) >= 1)


def section_throttle():
    tf.login_throttle_reset()
    admin = S["admin"]
    client = new_client()
    statuses = [post(client, "/api/login", {"email": admin["email"], "password": "Wrong-password-1"}).status_code
                for _ in range(10)]
    check("throttle: ten wrong passwords are answered with 401", statuses == [401] * 10)
    check("throttle: the next attempt is blocked even with the right password",
          signin(client, admin).status_code == 429)
    check("throttle: the lock is written to the audit log",
          audit_count("login_blocked", reason_like="%" + admin["email"] + "%") >= 1)
    tf.login_throttle_reset()
    check("throttle: sign-in works again once the lock is gone", signin(client, admin).status_code == 200)
    for _ in range(5):
        post(client, "/api/login", {"email": admin["email"], "password": "Wrong-password-1"})
    signin(client, admin)
    statuses = [post(client, "/api/login", {"email": admin["email"], "password": "Wrong-password-1"}).status_code
                for _ in range(9)]
    check("throttle: a successful sign-in clears the counter", statuses == [401] * 9)
    tf.login_throttle_reset()


def section_wiring():
    with open("audit_routes.py") as handle:
        audit_source = handle.read()
    with open("app.py") as handle:
        app_source = handle.read()
    with open("auth_system.py") as handle:
        auth_source = handle.read()
    with open("two_factor.py") as handle:
        tf_source = handle.read()
    rules = [r.rule for r in autopwn.app.url_map.iter_rules()]
    check("wiring: the second step route exists", "/api/login/2fa" in rules)
    check("wiring: the settings routes exist", all(p in rules for p in (STATUS, SETUP, ENABLE, DISABLE, RECOVERY)))
    check("wiring: the route audit lists the second step as public", '"/api/login/2fa"' in audit_source)
    check("wiring: the blueprint is registered in the app", "register_blueprint(tf_bp)" in app_source)
    check("wiring: sign-in asks the throttle", "login_throttled(email)" in auth_source)
    check("wiring: sign-in records failures", "login_record_failure(email)" in auth_source)
    check("wiring: sign-in checks whether the account has 2FA", 'is_enabled(user["id"])' in auth_source)
    check("wiring: no route sends out a whole database row", "jsonify(dict(" not in tf_source)
    for path in (SECOND, STATUS, SETUP, ENABLE):
        check("wiring: the kill switch keeps %s reachable" % path,
              path.startswith(admin_panel.KILL_SWITCH_ALLOWED_PREFIXES))


def section_crypto_and_tools():
    check("crypto: encrypting and decrypting returns the text", tf._decrypt(tf._encrypt("abc123")) == "abc123")
    check("crypto: garbage is rejected", tf._decrypt("not-a-token") is None)
    if not os.environ.get("AUTOPWN_2FA_KEY"):
        mode = os.stat(tf.KEY_FILE).st_mode & 0o777
        check("crypto: the key file is private to the owner", mode == 0o600, "(mode %s)" % oct(mode))
    memory = sqlite3.connect(":memory:")
    memory.execute("CREATE TABLE two_factor (user_id INTEGER PRIMARY KEY, secret_enc TEXT)")
    memory.execute("INSERT INTO two_factor VALUES (1, 'x'), (2, 'y')")
    removed = reset_two_factor.remove_two_factor(memory, 1)
    left = memory.execute("SELECT COUNT(*) FROM two_factor").fetchone()[0]
    check("reset tool: it removes the settings of one account only", removed == 1 and left == 1)
    memory.close()


def main():
    cleanup()
    S["admin"] = make_user("admin", "admin", 1)
    S["junior"] = make_user("junior", "junior_offensive", 0)
    tf._now = lambda: clock[0]
    try:
        for fn in (section_default_off, section_access, section_setup_and_enable, section_login_flow,
                   section_lockout, section_recovery, section_disable, section_throttle,
                   section_wiring, section_crypto_and_tools):
            guarded(fn)
    finally:
        tf._now = time.time
        tf.login_throttle_reset()
        cleanup()
    print("RESULT: %d passed, %d failed" % (passed, failed))
    sys.exit(1 if failed else 0)


main()
