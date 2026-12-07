"""
test_rbac_hardening3.py - Tests for scan rate limits, anomaly protection and the
Red Team / Blue Team separation of duties in the scan pipeline.

Reuses the fixtures of test_rbac.py. The real scan functions are replaced by
fakes for the duration of the test, so no scan or remediation is ever started.
Test users and their scan activity are removed afterwards.
"""

import os
import shutil
import sys
from datetime import datetime

import anomaly_engine
import test_rbac as base
from config import DATABASE_PATH
from database import get_connection

check = base.check
call = base.call
autopwn = base.autopwn
HERE = os.path.dirname(os.path.abspath(__file__))
SCAN_BODY = {"target_ip": "203.0.113.77", "authorization_confirmed": True}


def scalar(query, params=()):
    conn = get_connection()
    try:
        return conn.execute(query, params).fetchone()[0]
    finally:
        conn.close()


def activity_count(user_id):
    return scalar("SELECT COUNT(*) FROM scan_activity_log WHERE user_id = ?", (user_id,))


def account_status(user_id):
    return scalar("SELECT account_status FROM users WHERE id = ?", (user_id,))


def audit_count(event_type, user_id):
    return scalar("SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND user_id = ?", (event_type, user_id))


def seed_activity(user_id, count, age=None):
    conn = get_connection()
    try:
        for _ in range(count):
            if age:
                conn.execute(
                    "INSERT INTO scan_activity_log (user_id, target, created_at) VALUES (?, ?, datetime('now', ?))",
                    (user_id, "203.0.113.5", age))
            else:
                conn.execute("INSERT INTO scan_activity_log (user_id, target) VALUES (?, ?)",
                             (user_id, "203.0.113.5"))
        conn.commit()
    finally:
        conn.close()


def purge_test_activity():
    conn = get_connection()
    try:
        ids = [row["id"] for row in conn.execute(
            "SELECT id FROM users WHERE email LIKE ?", (f"%@{base.EMAIL_DOMAIN}",)).fetchall()]
        for uid in ids:
            conn.execute("DELETE FROM scan_activity_log WHERE user_id = ?", (uid,))
            conn.execute("DELETE FROM anomaly_flags WHERE user_id = ?", (uid,))
        conn.commit()
    finally:
        conn.close()


def run_code_checks():
    print("\n[1] Code hygiene")
    with open(os.path.join(HERE, "anomaly_engine.py"), "r", encoding="utf-8") as fh:
        source = fh.read()
    check("anomaly time windows use the database clock", "datetime('now', ?)" in source)
    check("administrators are protected from auto-pause", "never auto-paused" in source)
    with open(os.path.join(HERE, "templates", "index.html"), "r", encoding="utf-8") as fh:
        page = fh.read()
    check("dashboard explains the Red Team / Blue Team split", "Fixes are handled by the Blue Team" in page)


def run_pipeline(users, clients):
    print("\n[2] Pipeline: separation of duties and rate limits")
    calls = []

    def fake_pipeline(target_ip, user_id=None, auto_remediate=True):
        calls.append({"target": target_ip, "user_id": user_id, "auto": auto_remediate})
        return f"test-job-{len(calls)}"

    saved = (autopwn.start_pipeline, autopwn.is_ip_whitelisted)
    autopwn.start_pipeline = fake_pipeline
    autopwn.is_ip_whitelisted = lambda ip: True
    try:
        admin_id, red_id = users["adm"]["id"], users["jo"]["id"]

        response = call(clients["adm"], "POST", "/api/pipeline/start", SCAN_BODY)
        body = response.get_json() or {}
        check("administrator runs the full pipeline",
              response.status_code == 200 and body.get("auto_remediation") is True
              and calls and calls[-1]["auto"] is True,
              f"(got {response.status_code}: {body})")
        statuses = [call(clients["adm"], "POST", "/api/pipeline/start", SCAN_BODY).status_code for _ in range(6)]
        check("administrator is never rate limited", statuses == [200] * 6, f"(got {statuses})")
        check("administrator stays active and unrecorded",
              account_status(admin_id) == "active" and activity_count(admin_id) == 0)

        responses = [call(clients["jo"], "POST", "/api/pipeline/start", SCAN_BODY) for _ in range(3)]
        first = responses[0].get_json() or {}
        red_calls = [c for c in calls if c["user_id"] == red_id]
        check("red team pipeline is reconnaissance only",
              responses[0].status_code == 200 and first.get("auto_remediation") is False
              and bool(red_calls) and red_calls[0]["auto"] is False, f"(got {first})")
        check("red team daily limit applies (2 per day at trust 50)",
              [r.status_code for r in responses] == [200, 200, 429],
              f"(got {[r.status_code for r in responses]})")
        check("limit message explains the reason",
              "Daily scan limit" in ((responses[2].get_json() or {}).get("error", "")))
        check("scan activity is recorded for limited users", activity_count(red_id) == 2,
              f"(got {activity_count(red_id)})")

        for key in ("sd", "jd"):
            status = call(clients[key], "POST", "/api/pipeline/start", SCAN_BODY).status_code
            check(f"blue team user {key} cannot start a pipeline", status == 403, f"(got {status})")

        check("pipeline starts are written to the audit log",
              audit_count("pipeline_started", admin_id) >= 7 and audit_count("pipeline_started", red_id) >= 2)
    finally:
        autopwn.start_pipeline, autopwn.is_ip_whitelisted = saved


def run_scan_route(users, clients):
    print("\n[3] Single scan route")
    saved = (autopwn.run_recon, autopwn.is_ip_whitelisted)
    autopwn.run_recon = lambda target_ip, user_id=None, **kwargs: 424242
    autopwn.is_ip_whitelisted = lambda ip: True
    try:
        admin_id, red_id = users["adm"]["id"], users["jo2"]["id"]
        statuses = [call(clients["adm"], "POST", "/api/scan", SCAN_BODY).status_code for _ in range(6)]
        check("administrator can scan repeatedly without a limit", statuses == [200] * 6, f"(got {statuses})")
        check("administrator is not paused or recorded",
              account_status(admin_id) == "active" and activity_count(admin_id) == 0)

        statuses = [call(clients["jo2"], "POST", "/api/scan", SCAN_BODY).status_code for _ in range(3)]
        check("red team daily limit applies to the scan route", statuses == [200, 200, 429], f"(got {statuses})")
        check("scan starts are written to the audit log",
              audit_count("scan_started", admin_id) >= 6 and audit_count("scan_started", red_id) >= 2)
    finally:
        autopwn.run_recon, autopwn.is_ip_whitelisted = saved


def run_anomaly(users):
    print("\n[4] Anomaly engine")
    blue = users["jd"]["id"]
    admin_id = users["adm"]["id"]

    seed_activity(blue, 5, age="-2 hours")
    check("old activity is outside the rapid-fire window", anomaly_engine.check_rapid_fire_scanning(blue) is False)
    seed_activity(blue, 4)
    check("four recent scans are allowed", anomaly_engine.check_rapid_fire_scanning(blue) is False)
    seed_activity(blue, 1)
    check("five recent scans trigger the rapid-fire check", anomaly_engine.check_rapid_fire_scanning(blue) is True)
    check("the account is suspended automatically", account_status(blue) == "suspended")
    base.set_user(blue, account_status="active")

    anomaly_engine.auto_pause_user(admin_id, "regression test")
    check("administrator can never be auto-paused", account_status(admin_id) == "active")
    check("the skipped pause is logged", audit_count("auto_pause_skipped", admin_id) >= 1)


def main():
    backup = f"{DATABASE_PATH}.bak-rbac-hardening3-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup)
    print(f"[+] Database backup: {backup}")

    purge_test_activity()
    base.cleanup_fixtures()
    try:
        users, _ = base.create_fixtures()
        clients = {key: base.login(users, key) for key in base.USER_ORDER}
        run_code_checks()
        run_pipeline(users, clients)
        run_scan_route(users, clients)
        run_anomaly(users)
    finally:
        purge_test_activity()
        leftovers = base.cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users and test activity removed")

    print(f"\nRESULT: {base.results['pass']} passed, {base.results['fail']} failed")
    sys.exit(1 if base.results["fail"] else 0)


if __name__ == "__main__":
    main()
