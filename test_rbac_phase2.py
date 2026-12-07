"""
test_rbac_phase2.py - Regression tests for the Phase 2 dashboard APIs.

Reuses the fixtures of test_rbac.py. Creates temporary users, scans and
remediation entries, then removes everything it created. No real scan or
remediation is started.
"""

import contextlib
import io
import os
import re
import secrets
import shutil
import sys
from datetime import datetime

import test_rbac as base
from config import DATABASE_PATH
from database import get_connection

MARK = "TEST-RBAC"
check = base.check
call = base.call


def purge_markers():
    conn = get_connection()
    try:
        conn.execute("DELETE FROM remediation_log WHERE cve_id LIKE ?", (MARK + "%",))
        conn.execute("DELETE FROM vulnerabilities WHERE cve_id LIKE ?", (MARK + "%",))
        conn.execute(
            "UPDATE users SET created_by_admin_id = NULL WHERE email LIKE ?",
            (f"%@{base.EMAIL_DOMAIN}",),
        )
        conn.commit()
    finally:
        conn.close()


def seed_remediation(scan_ids):
    conn = get_connection()
    log_ids = {}
    try:
        for index, (key, scan_id) in enumerate(scan_ids.items(), start=1):
            cve = f"{MARK}-{key}"
            vuln_id = conn.execute(
                "INSERT INTO vulnerabilities (scan_id, service_id, cve_id, description, severity) "
                "VALUES (?, NULL, ?, ?, ?)",
                (scan_id, cve, "rbac test entry", "Low"),
            ).lastrowid
            log_ids[key] = conn.execute(
                "INSERT INTO remediation_log (scan_id, vulnerability_id, cve_id, category, status, target_ip) "
                "VALUES (?, ?, ?, ?, 'pending_approval', ?)",
                (scan_id, vuln_id, cve, "rbac_test", f"203.0.113.{index}"),
            ).lastrowid
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return log_ids


def log_status(log_id):
    conn = get_connection()
    try:
        row = conn.execute("SELECT status FROM remediation_log WHERE id = ?", (log_id,)).fetchone()
    finally:
        conn.close()
    return row["status"] if row else None


def run_remediation(clients, scan_ids, log_ids):
    print("\n[1] Remediation log: scoping and safety")
    for key in base.USER_ORDER:
        expected, _ = base.expected_visible(key, scan_ids)
        response = call(clients[key], "GET", "/api/remediation/log?limit=500")
        data = response.get_json()
        rows = data if isinstance(data, list) else []
        seen = {row["scan_id"] for row in rows if str(row.get("cve_id", "")).startswith(MARK)}
        leaked = any("backup_data" in row or "structured_events" in row for row in rows)
        check(f"{key:4} sees exactly its remediation entries",
              response.status_code == 200 and seen == expected and not leaked,
              f"(status {response.status_code}, saw {sorted(seen)}, expected {sorted(expected)})")

    admin = clients["adm"]
    check("unknown status filter is rejected",
          call(admin, "GET", "/api/remediation/log?status=bogus").status_code == 400)
    rows = call(admin, "GET", "/api/remediation/log?status=pending_approval&limit=500").get_json()
    check("status filter works",
          isinstance(rows, list) and all(row["status"] == "pending_approval" for row in rows))
    rows = call(admin, "GET", f"/api/remediation/log?scan_id={scan_ids['jo']}").get_json()
    check("scan filter works",
          isinstance(rows, list) and bool(rows) and all(row["scan_id"] == scan_ids["jo"] for row in rows))

    own = call(clients["jo2"], "GET", f"/api/remediation/log/{log_ids['jo2']}")
    body = own.get_json() or {}
    check("owner can open the details of an own entry",
          own.status_code == 200 and "output_log" in body and "backup_data" not in body)
    check("entry of an invisible scan returns 404",
          call(clients["jo2"], "GET", f"/api/remediation/log/{log_ids['adm']}").status_code == 404)
    check("missing entry returns 404",
          call(admin, "GET", "/api/remediation/log/99999999").status_code == 404)

    summary = call(admin, "GET", f"/api/remediation/summary/{scan_ids['adm']}").get_json() or {}
    entries = summary.get("remediation_log", [])
    check("remediation summary never exposes backup data",
          bool(entries) and all("backup_data" not in entry for entry in entries))

    target = log_ids["jd"]
    check("junior defensive cannot reject a fix",
          call(clients["jd"], "POST", f"/api/remediation/reject/{target}", {"reason": "rbac test"}).status_code == 403)
    response = call(clients["sd"], "POST", f"/api/remediation/reject/{target}", {"reason": "rbac test"})
    check("senior defensive can reject a fix",
          response.status_code == 200 and log_status(target) == "rejected",
          f"(got {response.status_code}: {response.get_json()})")


def patch_user(client, users, key, body):
    return call(client, "PATCH", f"/api/admin/users/{users[key]['id']}", body)


def run_user_management(clients, users, scan_ids):
    print("\n[2] User management (role and supervisor changes)")
    admin = clients["adm"]
    so_id, sd_id = users["so"]["id"], users["sd"]["id"]

    check("non-admin cannot change users", patch_user(clients["so"], users, "jo", {"manager_id": so_id}).status_code == 403)

    response = patch_user(admin, users, "jo2", {"manager_id": so_id})
    check("admin can assign a supervisor", response.status_code == 200, f"(got {response.status_code}: {response.get_json()})")
    listing = call(clients["so"], "GET", "/api/scans").get_json() or []
    check("senior now sees the new team member's scans", scan_ids["jo2"] in {scan["id"] for scan in listing})

    check("role change with a supervisor of the wrong team is rejected",
          patch_user(admin, users, "jo", {"role": "junior_defensive"}).status_code == 400)
    response = patch_user(admin, users, "jo", {"role": "junior_defensive", "manager_id": sd_id})
    check("role and supervisor can be changed together", response.status_code == 200,
          f"(got {response.status_code}: {response.get_json()})")
    status = call(clients["jo"], "POST", "/api/remediate", {}).status_code
    check("new role applies immediately without signing in again", status not in (401, 403), f"(got {status})")
    response = patch_user(admin, users, "jo", {"role": "junior_offensive", "manager_id": so_id})
    check("role can be changed back", response.status_code == 200, f"(got {response.status_code})")

    check("senior with team members cannot change role",
          patch_user(admin, users, "so", {"role": "senior_defensive"}).status_code == 400)
    check("senior cannot get a supervisor",
          patch_user(admin, users, "sd", {"manager_id": so_id}).status_code == 400)
    check("administrator account cannot be modified",
          patch_user(admin, users, "adm", {"role": "senior_offensive"}).status_code == 400)
    check("unknown fields are rejected",
          patch_user(admin, users, "jo", {"email": "someone@example.com"}).status_code == 400)
    check("non-existing supervisor is rejected",
          patch_user(admin, users, "jo", {"manager_id": 99999999}).status_code == 400)
    check("boolean supervisor is rejected",
          patch_user(admin, users, "jo", {"manager_id": True}).status_code == 400)

    saved = os.environ.get("AUTOPWN_API_KEY")
    api_key = secrets.token_urlsafe(24)
    try:
        os.environ["AUTOPWN_API_KEY"] = api_key
        status = call(base.autopwn.app.test_client(), "PATCH", f"/api/admin/users/{users['jo']['id']}",
                      {"manager_id": so_id}, headers={"X-API-Key": api_key}).status_code
    finally:
        if saved is None:
            os.environ.pop("AUTOPWN_API_KEY", None)
        else:
            os.environ["AUTOPWN_API_KEY"] = saved
    check("API key cannot manage users", status == 403, f"(got {status})")

    check("unknown user returns 404", call(admin, "PATCH", "/api/admin/users/99999999", {"manager_id": so_id}).status_code == 404)


def create_user(client, payload):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        response = call(client, "POST", "/api/admin/create-user", payload)
    return response, buffer.getvalue()


def run_account_creation(clients, users):
    print("\n[3] Account creation rules and first sign-in")
    admin = clients["adm"]
    so_id = users["so"]["id"]
    domain = base.EMAIL_DOMAIN

    cases = [
        ("junior without a supervisor is rejected", {"role": "junior_offensive"}),
        ("senior with a supervisor is rejected", {"role": "senior_offensive", "manager_id": so_id}),
        ("second administrator is rejected", {"role": "admin"}),
        ("non-numeric supervisor is rejected", {"role": "junior_offensive", "manager_id": "5"}),
        ("unknown role is rejected", {"role": "super_user"}),
        ("supervisor of the wrong team is rejected", {"role": "junior_defensive", "manager_id": so_id}),
    ]
    for index, (label, extra) in enumerate(cases):
        payload = {"full_name": "RBAC Case", "email": f"rbac.case{index}@{domain}", "purpose": "company"}
        payload.update(extra)
        response, _ = create_user(admin, payload)
        check(label, response.status_code == 400, f"(got {response.status_code})")

    email = f"rbac.newhire@{domain}"
    payload = {"full_name": "RBAC New Hire", "email": email, "purpose": "company",
               "role": "junior_offensive", "manager_id": so_id}
    response, _ = create_user(clients["so"], payload)
    check("non-admin cannot create accounts", response.status_code == 403, f"(got {response.status_code})")

    response, output = create_user(admin, payload)
    check("valid junior account is created", response.status_code == 201,
          f"(got {response.status_code}: {response.get_json()})")
    duplicate, _ = create_user(admin, payload)
    check("duplicate email is rejected", duplicate.status_code == 409, f"(got {duplicate.status_code})")

    match = re.search(r"Temporary password: (\S+)", output)
    check("a temporary password was issued", bool(match))
    if not match:
        return
    temp_password = match.group(1)

    client = base.autopwn.app.test_client()
    login = call(client, "POST", "/api/login", {"email": email, "password": temp_password})
    body = login.get_json() or {}
    check("new user can sign in and must change the password",
          login.status_code == 200 and body.get("must_change_password") is True)
    blocked = call(client, "GET", "/api/scans")
    check("new user is blocked until the password is changed",
          blocked.status_code == 403 and (blocked.get_json() or {}).get("must_change_password") is True)

    new_password = "Rbac-" + secrets.token_urlsafe(12) + "Aa1"
    check("weak new password is rejected",
          call(client, "POST", "/api/change-password",
               {"current_password": temp_password, "new_password": "short"}).status_code == 400)
    check("wrong current password is rejected",
          call(client, "POST", "/api/change-password",
               {"current_password": "not-the-password", "new_password": new_password}).status_code == 401)
    changed = call(client, "POST", "/api/change-password",
                   {"current_password": temp_password, "new_password": new_password})
    check("strong new password is accepted", changed.status_code == 200,
          f"(got {changed.status_code}: {changed.get_json()})")
    check("reusing the current password is rejected",
          call(client, "POST", "/api/change-password",
               {"current_password": new_password, "new_password": new_password}).status_code == 400)
    check("new user can use the platform after changing the password",
          call(client, "GET", "/api/scans").status_code == 200)
    again = call(base.autopwn.app.test_client(), "POST", "/api/login", {"email": email, "password": new_password})
    check("new user can sign in with the new password",
          again.status_code == 200 and (again.get_json() or {}).get("must_change_password") is False)


def run_self_protection(clients, users):
    print("\n[4] Administrator self-protection")
    admin_id = users["adm"]["id"]
    for action in ("suspend", "ban"):
        status = call(clients["adm"], "POST", f"/api/admin/users/{admin_id}/{action}", {}).status_code
        check(f"administrator cannot {action} their own account", status == 400, f"(got {status})")


def main():
    backup = f"{DATABASE_PATH}.bak-rbac-phase2-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup)
    print(f"[+] Database backup: {backup}")

    purge_markers()
    base.cleanup_fixtures()
    try:
        users, scan_ids = base.create_fixtures()
        clients = {key: base.login(users, key) for key in base.USER_ORDER}
        log_ids = seed_remediation(scan_ids)
        print(f"[+] Created {len(users)} test users, {len(scan_ids)} test scans, {len(log_ids)} test remediation entries")
        run_remediation(clients, scan_ids, log_ids)
        run_user_management(clients, users, scan_ids)
        run_account_creation(clients, users)
        run_self_protection(clients, users)
    finally:
        purge_markers()
        leftovers = base.cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users, scans and remediation entries removed")

    print(f"\nRESULT: {base.results['pass']} passed, {base.results['fail']} failed")
    sys.exit(1 if base.results["fail"] else 0)


if __name__ == "__main__":
    main()
