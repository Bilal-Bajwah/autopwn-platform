"""
test_rbac.py - End-to-end RBAC regression test for the AutoPwn platform.

Creates temporary test users and scans, exercises every role against every
protected route through Flask's test client, verifies data scoping and
account-state handling, then removes everything it created.
No real scans or remediations are ever started: all requests carry empty
bodies, so permitted roles stop at input validation.
"""

import logging

logging.disable(logging.CRITICAL)

import os
import secrets
import shutil
import sqlite3
import sys
from datetime import datetime

from werkzeug.security import generate_password_hash

import app as autopwn
import rbac
from config import DATABASE_PATH
from database import get_connection

EMAIL_DOMAIN = "autopwn-test.invalid"

# key, role, is_admin, manager key (managers must be listed before their reports)
FIXTURES = [
    ("adm", "admin", 1, None),
    ("so", "senior_offensive", 0, None),
    ("jo", "junior_offensive", 0, "so"),
    ("jo2", "junior_offensive", 0, None),
    ("sd", "senior_defensive", 0, None),
    ("jd", "junior_defensive", 0, "sd"),
]
USER_ORDER = [fixture[0] for fixture in FIXTURES]

ALL = set(USER_ORDER)
OFFENSIVE = {"adm", "so", "jo", "jo2"}
DEFENSIVE = {"adm", "sd", "jd"}
SENIOR_DEFENSIVE = {"adm", "sd"}
ADMIN_ONLY = {"adm"}

results = {"pass": 0, "fail": 0}


def check(label, condition, detail=""):
    if condition:
        results["pass"] += 1
        print(f"  PASS  {label}")
    else:
        results["fail"] += 1
        print(f"  FAIL  {label}  {detail}")


def call(client, method, path, body=None, headers=None):
    # The in-memory rate limiter would otherwise block a long test run.
    autopwn._rate_store.clear()
    kwargs = {}
    if body is not None:
        kwargs["json"] = body
    if headers:
        kwargs["headers"] = headers
    return client.open(path, method=method, **kwargs)


def cleanup_fixtures():
    """Removes test users and their scans. Returns the number of users that could not be deleted."""
    leftovers = 0
    conn = get_connection()
    try:
        ids = [row["id"] for row in conn.execute(
            "SELECT id FROM users WHERE email LIKE ?", (f"%@{EMAIL_DOMAIN}",)).fetchall()]
        for uid in ids:
            conn.execute("DELETE FROM scans WHERE user_id = ?", (uid,))
        conn.execute("UPDATE users SET manager_id = NULL WHERE email LIKE ?", (f"%@{EMAIL_DOMAIN}",))
        for uid in ids:
            try:
                conn.execute("DELETE FROM users WHERE id = ?", (uid,))
            except sqlite3.IntegrityError:
                conn.execute("UPDATE users SET account_status = 'banned' WHERE id = ?", (uid,))
                leftovers += 1
        conn.commit()
    finally:
        conn.close()
    return leftovers


def create_fixtures():
    users, scans = {}, {}
    conn = get_connection()
    try:
        for index, (key, role, is_admin, manager_key) in enumerate(FIXTURES, start=1):
            password = secrets.token_urlsafe(18) + "Aa1"
            email = f"rbac.{key}@{EMAIL_DOMAIN}"
            manager_id = users[manager_key]["id"] if manager_key else None
            cursor = conn.execute(
                "INSERT INTO users (full_name, email, password_hash, organization, purpose, "
                "email_verified, account_status, trust_score, is_admin, must_change_password, "
                "role, manager_id) VALUES (?, ?, ?, ?, ?, 1, 'active', 50, ?, 0, ?, ?)",
                (f"RBAC Test {key}", email, generate_password_hash(password), "AutoPwn Test",
                 "company", is_admin, role, manager_id),
            )
            users[key] = {"id": cursor.lastrowid, "email": email, "password": password}
            scan_cursor = conn.execute(
                "INSERT INTO scans (target_ip, started_at, status, user_id) VALUES (?, ?, ?, ?)",
                (f"203.0.113.{index}", datetime.now().isoformat(), "completed", users[key]["id"]),
            )
            scans[key] = scan_cursor.lastrowid
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return users, scans


def set_user(user_id, **fields):
    conn = get_connection()
    try:
        assignments = ", ".join(f"{name} = ?" for name in fields)
        conn.execute(f"UPDATE users SET {assignments} WHERE id = ?", (*fields.values(), user_id))
        conn.commit()
    finally:
        conn.close()


def login(users, key):
    client = autopwn.app.test_client()
    response = call(client, "POST", "/api/login",
                    {"email": users[key]["email"], "password": users[key]["password"]})
    if response.status_code != 200:
        raise RuntimeError(f"Fixture login failed for '{key}': HTTP {response.status_code}")
    return client


def run_role_matrix(clients, scan_ids):
    print("\n[1] Role permission matrix (every role against every protected route)")
    routes = [
        ("GET", "/api/me", None, ALL),
        ("GET", "/api/docs", None, ALL),
        ("GET", "/api/scans", None, ALL),
        ("GET", "/api/v1/scans", None, ALL),
        ("GET", "/api/v1/dashboard/stats", None, ALL),
        ("GET", "/api/whitelist", None, ALL),
        ("GET", "/api/pipeline/status/does-not-exist", None, ALL),
        ("POST", "/api/whitelist", {}, ADMIN_ONLY),
        ("GET", "/api/metrics", None, ADMIN_ONLY),
        ("DELETE", f"/api/scans/{scan_ids['adm']}", None, ADMIN_ONLY),
        ("POST", "/api/authorize", {}, OFFENSIVE),
        ("POST", "/api/scan", {}, OFFENSIVE),
        ("POST", "/api/pipeline/start", {}, OFFENSIVE),
        ("POST", "/api/remediate", {}, DEFENSIVE),
        ("POST", "/api/remediation/approve/99999999", {}, SENIOR_DEFENSIVE),
        ("POST", "/api/remediation/reject/99999999", {}, SENIOR_DEFENSIVE),
        ("POST", "/api/remediation/rollback/99999999", {}, SENIOR_DEFENSIVE),
        ("GET", "/api/admin/users", None, ADMIN_ONLY),
        ("GET", "/api/admin/audit-log", None, ADMIN_ONLY),
        ("GET", "/api/admin/queue", None, ADMIN_ONLY),
        ("GET", "/api/admin/killswitch/status", None, ADMIN_ONLY),
    ]
    for method, path, body, allowed in routes:
        problems = []
        for key in USER_ORDER:
            status = call(clients[key], method, path, body).status_code
            if key in allowed:
                if status in (401, 403) or (status >= 500 and status != 501):
                    problems.append(f"{key} should be allowed, got {status}")
            elif status != 403:
                problems.append(f"{key} should get 403, got {status}")
        check(f"{method:6} {path}", not problems, "; ".join(problems))


def expected_visible(key, scan_ids):
    everything = set(scan_ids.values())
    if key == "adm":
        return everything, True
    if key == "so":
        return {scan_ids["so"], scan_ids["jo"]}, False
    if key in ("jo", "jo2"):
        return {scan_ids[key]}, False
    if rbac.DEFENSIVE_SEES_ALL_SCANS:
        return everything, True
    return ({scan_ids["sd"], scan_ids["jd"]} if key == "sd" else {scan_ids["jd"]}), False


def run_data_scoping(clients, scan_ids):
    print("\n[2] Data scoping (who can see which scans)")
    conn = get_connection()
    legacy = conn.execute(
        "SELECT MIN(id) AS id FROM scans WHERE target_ip NOT LIKE '203.0.113.%'").fetchone()["id"]
    conn.close()
    probe_ids = dict(scan_ids)
    if legacy is not None:
        probe_ids["legacy"] = legacy

    for key in USER_ORDER:
        expected, unrestricted = expected_visible(key, scan_ids)
        problems = []

        listing = call(clients[key], "GET", "/api/scans").get_json() or []
        returned = {scan["id"] for scan in listing}
        paged = call(clients[key], "GET", "/api/v1/scans?per_page=500").get_json() or {}
        returned_v1 = {scan["id"] for scan in paged.get("data", [])}
        for label, ids in (("/api/scans", returned), ("/api/v1/scans", returned_v1)):
            if unrestricted and not expected <= ids:
                problems.append(f"{label} is missing scans it should show")
            if not unrestricted and ids != expected:
                problems.append(f"{label} returned {sorted(ids)} instead of {sorted(expected)}")

        for name, scan_id in probe_ids.items():
            should_see = scan_id in expected or (name == "legacy" and unrestricted)
            for path in (f"/api/scans/{scan_id}", f"/api/remediation/summary/{scan_id}"):
                status = call(clients[key], "GET", path).status_code
                if should_see and status != 200:
                    problems.append(f"{path} should be 200, got {status}")
                if not should_see and status != 404:
                    problems.append(f"{path} should be 404, got {status}")
        check(f"{key:4} sees exactly the scans it should", not problems, "; ".join(problems[:3]))


def run_account_state(users):
    print("\n[3] Account state is enforced on every request")
    jo = users["jo"]

    client = login(users, "jo")
    set_user(jo["id"], account_status="suspended")
    status = call(client, "GET", "/api/scans").status_code
    check("suspended user's existing session is blocked immediately", status == 403, f"(got {status})")
    fresh = autopwn.app.test_client()
    status = call(fresh, "POST", "/api/login", {"email": jo["email"], "password": jo["password"]}).status_code
    check("suspended user cannot log in", status == 403, f"(got {status})")
    set_user(jo["id"], account_status="active")

    client = login(users, "jo")
    set_user(jo["id"], must_change_password=1)
    response = call(client, "GET", "/api/scans")
    flagged = (response.get_json() or {}).get("must_change_password") is True
    check("temporary-password user is blocked until the password is changed",
          response.status_code == 403 and flagged, f"(got {response.status_code})")
    set_user(jo["id"], must_change_password=0)

    client = login(users, "jo")
    before = call(client, "POST", "/api/remediate", {}).status_code
    set_user(jo["id"], role="junior_defensive")
    after = call(client, "POST", "/api/remediate", {}).status_code
    set_user(jo["id"], role="junior_offensive")
    check("role change takes effect without logging in again", before == 403 and after not in (401, 403),
          f"(before {before}, after {after})")

    status = call(autopwn.app.test_client(), "GET", "/api/scans").status_code
    check("anonymous request is rejected", status == 401, f"(got {status})")


def run_api_key():
    print("\n[4] API key handling")
    anon = autopwn.app.test_client()
    saved = os.environ.get("AUTOPWN_API_KEY")
    try:
        os.environ.pop("AUTOPWN_API_KEY", None)
        status = call(anon, "GET", "/api/scans", headers={"X-API-Key": "change-me-in-production"}).status_code
        check("default key is rejected when no key is configured", status == 401, f"(got {status})")

        os.environ["AUTOPWN_API_KEY"] = "change-me-in-production"
        status = call(anon, "GET", "/api/scans", headers={"X-API-Key": "change-me-in-production"}).status_code
        check("default key is rejected even when configured", status == 401, f"(got {status})")

        test_key = secrets.token_urlsafe(24)
        os.environ["AUTOPWN_API_KEY"] = test_key
        status = call(anon, "GET", "/api/scans", headers={"X-API-Key": test_key}).status_code
        check("a real configured key is accepted in the header", status == 200, f"(got {status})")
        status = call(anon, "GET", "/api/scans", headers={"X-API-Key": test_key + "x"}).status_code
        check("a wrong key is rejected", status == 401, f"(got {status})")
        status = call(anon, "GET", f"/api/scans?api_key={test_key}").status_code
        check("a key in the URL query string is rejected", status == 401, f"(got {status})")
    finally:
        if saved is None:
            os.environ.pop("AUTOPWN_API_KEY", None)
        else:
            os.environ["AUTOPWN_API_KEY"] = saved


def main():
    backup_path = f"{DATABASE_PATH}.bak-rbac-test-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup_path)
    print(f"[+] Database backup: {backup_path}")

    cleanup_fixtures()
    try:
        users, scan_ids = create_fixtures()
        print(f"[+] Created {len(users)} test users and {len(scan_ids)} test scans")
        clients = {key: login(users, key) for key in USER_ORDER}
        run_role_matrix(clients, scan_ids)
        run_data_scoping(clients, scan_ids)
        run_account_state(users)
        run_api_key()
    finally:
        leftovers = cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users and test scans removed")

    print(f"\nRESULT: {results['pass']} passed, {results['fail']} failed")
    sys.exit(1 if results["fail"] else 0)


if __name__ == "__main__":
    main()
