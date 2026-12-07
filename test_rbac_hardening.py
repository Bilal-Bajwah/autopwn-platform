"""
test_rbac_hardening.py - Regression tests for the security hardening layer.

Reuses the fixtures of test_rbac.py, creates temporary users and removes them
afterwards. No real scan or remediation is started.
"""

import os
import re
import secrets
import shutil
import sys
import time
from datetime import datetime

import test_rbac as base
from config import DATABASE_PATH

check = base.check
call = base.call
HERE = os.path.dirname(os.path.abspath(__file__))
EVIL = "http://evil.example"


def run_configuration(users):
    print("\n[1] Secret key and cookie configuration")
    with open(os.path.join(HERE, "app.py"), "r", encoding="utf-8") as fh:
        source = fh.read()
    check("no secret key is hardcoded in app.py", not re.search(r"secret_key\s*=\s*[\"']", source))
    check("secret key is long enough", len(base.autopwn.app.secret_key or "") >= 32)

    if os.environ.get("AUTOPWN_SECRET_KEY"):
        check("secret key comes from the environment", True)
    else:
        path = os.path.join(HERE, "instance", "secret_key")
        mode = (os.stat(path).st_mode & 0o777) if os.path.exists(path) else None
        check("secret key file exists and is private (600)", mode == 0o600,
              f"(mode {oct(mode) if mode is not None else 'missing'})")

    config = base.autopwn.app.config
    check("session cookie is HttpOnly", config.get("SESSION_COOKIE_HTTPONLY") is True)
    check("session cookie uses SameSite=Lax", config.get("SESSION_COOKIE_SAMESITE") == "Lax")

    client = base.autopwn.app.test_client()
    response = call(client, "POST", "/api/login",
                    {"email": users["adm"]["email"], "password": users["adm"]["password"]})
    cookies = " ".join(response.headers.getlist("Set-Cookie"))
    check("login cookie carries HttpOnly and SameSite=Lax",
          "HttpOnly" in cookies and "SameSite=Lax" in cookies, f"({cookies[:90]})")


def run_headers():
    print("\n[2] CORS and response headers")
    anon = base.autopwn.app.test_client()
    response = call(anon, "GET", "/api/health", headers={"Origin": EVIL})
    check("foreign origins get no CORS permission", "Access-Control-Allow-Origin" not in response.headers)
    check("nosniff header is set", response.headers.get("X-Content-Type-Options") == "nosniff")
    check("framing is denied", response.headers.get("X-Frame-Options") == "DENY")
    check("API responses are not cached", response.headers.get("Cache-Control") == "no-store")
    page = call(anon, "GET", "/dashboard")
    csp = page.headers.get("Content-Security-Policy", "")
    check("dashboard sends a Content-Security-Policy",
          "frame-ancestors 'none'" in csp and "default-src 'self'" in csp)


def run_origin_check(clients):
    print("\n[3] Cross-origin write protection")
    admin = clients["adm"]
    response = call(admin, "POST", "/api/whitelist", {}, headers={"Origin": EVIL})
    message = (response.get_json() or {}).get("error", "")
    check("cross-origin write is blocked", response.status_code == 403 and "Cross-origin" in message,
          f"(got {response.status_code}: {message})")
    response = call(admin, "POST", "/api/whitelist", {}, headers={"Origin": "http://localhost"})
    check("same-origin write is allowed", response.status_code == 400, f"(got {response.status_code})")
    response = call(admin, "GET", "/api/scans", headers={"Origin": EVIL})
    check("cross-origin reads are not affected by the write check", response.status_code == 200,
          f"(got {response.status_code})")


def run_sessions(users):
    print("\n[4] Session lifetime")
    client = base.login(users, "adm")
    check("fresh session is accepted", call(client, "GET", "/api/scans").status_code == 200)
    with client.session_transaction() as sess:
        stamped = isinstance(sess.get("last_seen"), int)
        sess["last_seen"] = int(time.time()) - 10 * 24 * 3600
    check("activity is tracked in the session", stamped)
    status = call(client, "GET", "/api/scans").status_code
    check("idle session expires", status == 401, f"(got {status})")


def run_admin_surface():
    print("\n[5] Admin panel accepts interactive administrators only")
    saved = os.environ.get("AUTOPWN_API_KEY")
    key = secrets.token_urlsafe(24)
    os.environ["AUTOPWN_API_KEY"] = key
    try:
        anon = base.autopwn.app.test_client()
        targets = [
            ("GET", "/api/admin/users", None),
            ("GET", "/api/admin/audit-log", None),
            ("GET", "/api/admin/killswitch/status", None),
            ("POST", "/api/admin/create-user", {}),
        ]
        for method, path, body in targets:
            status = call(anon, method, path, body, headers={"X-API-Key": key}).status_code
            check(f"API key cannot use {path}", status == 403, f"(got {status})")
    finally:
        if saved is None:
            os.environ.pop("AUTOPWN_API_KEY", None)
        else:
            os.environ["AUTOPWN_API_KEY"] = saved


def run_account_state(users):
    print("\n[6] Suspended and banned users are cut off everywhere")
    jo = users["jo"]
    client = base.login(users, "jo")
    check("signed-in user can read the own profile", call(client, "GET", "/api/me").status_code == 200)
    base.set_user(jo["id"], account_status="suspended")
    status = call(client, "GET", "/api/me").status_code
    check("suspended user is cut off from /api/me", status == 401, f"(got {status})")
    base.set_user(jo["id"], account_status="active")

    client = base.login(users, "jo")
    base.set_user(jo["id"], account_status="banned")
    status = call(client, "POST", "/api/change-password",
                  {"current_password": jo["password"], "new_password": "Another-Pass-2026x"}).status_code
    check("banned user cannot change a password", status == 401, f"(got {status})")
    base.set_user(jo["id"], account_status="active")


def main():
    backup = f"{DATABASE_PATH}.bak-rbac-hardening-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup)
    print(f"[+] Database backup: {backup}")

    base.cleanup_fixtures()
    try:
        users, _ = base.create_fixtures()
        clients = {key: base.login(users, key) for key in base.USER_ORDER}
        run_configuration(users)
        run_headers()
        run_origin_check(clients)
        run_sessions(users)
        run_admin_surface()
        run_account_state(users)
    finally:
        leftovers = base.cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users and test scans removed")

    print(f"\nRESULT: {base.results['pass']} passed, {base.results['fail']} failed")
    sys.exit(1 if base.results["fail"] else 0)


if __name__ == "__main__":
    main()
