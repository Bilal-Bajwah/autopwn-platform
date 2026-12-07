"""
test_rbac_hardening2.py - Tests for debug mode, remediation target binding and
authorization-request access control.

Reuses the fixtures of test_rbac.py and test_rbac_phase2.py, creates temporary
users, scans and remediation entries, then removes everything it created.
No real scan or remediation is started: every test target is outside the
whitelist, so requests are rejected before any fix could run.
"""

import os
import secrets
import shutil
import sys
from datetime import datetime

import test_rbac as base
import test_rbac_phase2 as phase2
from config import DATABASE_PATH, DEBUG_MODE, FLASK_HOST
from database import get_connection

check = base.check
call = base.call
HERE = os.path.dirname(os.path.abspath(__file__))


def target_of(log_id):
    conn = get_connection()
    try:
        row = conn.execute("SELECT target_ip FROM remediation_log WHERE id = ?", (log_id,)).fetchone()
    finally:
        conn.close()
    return row["target_ip"] if row else None


def run_configuration():
    print("\n[1] Server configuration and code hygiene")
    check("Flask debug mode is off", DEBUG_MODE is False, f"(DEBUG_MODE is {DEBUG_MODE})")
    host_ok = FLASK_HOST == "127.0.0.1" or bool(os.environ.get("AUTOPWN_HOST"))
    check("server listens on localhost unless a host is configured explicitly", host_ok,
          f"(host is {FLASK_HOST})")
    with open(os.path.join(HERE, "remediation_engine.py"), "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    unguarded = [n for n, line in enumerate(lines, 1)
                 if 'entry["output_log"]' in line and 'or ""' not in line]
    check("every read of output_log is NULL-safe", not unguarded, f"(lines {unguarded})")
    check("no redundant NULL guards remain", not any('or "") or ""' in line for line in lines))


def run_target_binding(clients, log_ids):
    print("\n[2] Remediation actions are bound to the stored target")
    senior = clients["sd"]
    entry_id = log_ids["jo"]
    stored = target_of(entry_id)

    check("approve on a missing entry returns 404",
          call(senior, "POST", "/api/remediation/approve/99999999", {}).status_code == 404)
    check("rollback on a missing entry returns 404",
          call(senior, "POST", "/api/remediation/rollback/99999999", {}).status_code == 404)

    for kind in ("approve", "rollback"):
        path = f"/api/remediation/{kind}/{entry_id}"
        response = call(senior, "POST", path, {"target_ip": "203.0.113.250"})
        check(f"{kind} with a different target_ip is rejected", response.status_code == 400,
              f"(got {response.status_code}: {response.get_json()})")
        response = call(senior, "POST", path, {"target_ip": stored})
        check(f"{kind} on a target outside the whitelist is rejected", response.status_code == 403,
              f"(got {response.status_code}: {response.get_json()})")
        response = call(senior, "POST", path, {})
        check(f"{kind} without target_ip uses the stored target and is still checked",
              response.status_code == 403, f"(got {response.status_code}: {response.get_json()})")

    check("rejected requests left the entry untouched",
          phase2.log_status(entry_id) == "pending_approval")


def run_target_requests(users, clients):
    print("\n[3] Authorization-request routes")
    expected = {"adm": 200, "so": 200, "jo": 200, "jo2": 200, "sd": 403, "jd": 403}
    for key in base.USER_ORDER:
        status = call(clients[key], "GET", "/api/targets").status_code
        check(f"{key:4} GET /api/targets returns {expected[key]}", status == expected[key], f"(got {status})")

    status = call(base.autopwn.app.test_client(), "GET", "/api/targets").status_code
    check("anonymous request is rejected", status == 401, f"(got {status})")

    saved = os.environ.get("AUTOPWN_API_KEY")
    api_key = secrets.token_urlsafe(24)
    os.environ["AUTOPWN_API_KEY"] = api_key
    try:
        status = call(base.autopwn.app.test_client(), "GET", "/api/targets",
                      headers={"X-API-Key": api_key}).status_code
    finally:
        if saved is None:
            os.environ.pop("AUTOPWN_API_KEY", None)
        else:
            os.environ["AUTOPWN_API_KEY"] = saved
    check("API key cannot use the authorization-request routes", status == 403, f"(got {status})")

    junior = users["jo"]
    client = base.login(users, "jo")
    base.set_user(junior["id"], must_change_password=1)
    response = call(client, "GET", "/api/targets")
    flagged = (response.get_json() or {}).get("must_change_password") is True
    check("temporary-password user is blocked from these routes",
          response.status_code == 403 and flagged, f"(got {response.status_code})")
    base.set_user(junior["id"], must_change_password=0)


def main():
    backup = f"{DATABASE_PATH}.bak-rbac-hardening2-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup)
    print(f"[+] Database backup: {backup}")

    phase2.purge_markers()
    base.cleanup_fixtures()
    try:
        users, scan_ids = base.create_fixtures()
        clients = {key: base.login(users, key) for key in base.USER_ORDER}
        log_ids = phase2.seed_remediation(scan_ids)
        run_configuration()
        run_target_binding(clients, log_ids)
        run_target_requests(users, clients)
    finally:
        phase2.purge_markers()
        leftovers = base.cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users, scans and remediation entries removed")

    print(f"\nRESULT: {base.results['pass']} passed, {base.results['fail']} failed")
    sys.exit(1 if base.results["fail"] else 0)


if __name__ == "__main__":
    main()
