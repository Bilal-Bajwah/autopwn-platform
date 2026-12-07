"""
test_rbac_request_rules.py - Tests for request pre-checks and the platform-host guard.

Reuses the fixtures of test_rbac.py and test_rbac_phase2.py. The scan and pipeline functions are
replaced by fakes, so nothing is ever scanned or remediated. Test data is removed afterwards.
"""

import os
import shutil
import sys
from datetime import datetime

import host_guard
import test_rbac as base
import test_rbac_phase2 as phase2
import test_rbac_requests as requests_test
from config import DATABASE_PATH

check = base.check
call = base.call
autopwn = base.autopwn
guarded = requests_test.guarded
scalar = requests_test.scalar


def request_count(user_id):
    return scalar("SELECT COUNT(*) FROM authorization_requests WHERE user_id = ?", (user_id,))


def error_of(response):
    return (response.get_json() or {}).get("error", "")


def run_prechecks(users, clients):
    print("\n[1] Request pre-checks")
    red = clients["jo"]
    user_id = users["jo"]["id"]

    response = call(red, "POST", "/api/targets/request", {"target": "203.0.113.110", "target_type": "lab_ip"})
    check("lab IP without an academic email is explained, not recorded",
          response.status_code == 400 and "academic" in error_of(response) and request_count(user_id) == 0,
          f"(got {response.status_code}: {error_of(response)}, rows {request_count(user_id)})")

    response = call(red, "POST", "/api/targets/request",
                    {"target": "203.0.113.111", "target_type": "company_ip", "company_domain": "other-company.test"})
    check("a company domain that does not match the email is explained, not recorded",
          response.status_code == 400 and "does not match" in error_of(response) and request_count(user_id) == 0,
          f"(got {response.status_code}: {error_of(response)}, rows {request_count(user_id)})")

    response = call(red, "POST", "/api/targets/request",
                    {"target": "203.0.113.112", "target_type": "company_ip", "company_domain": base.EMAIL_DOMAIN})
    body = response.get_json() or {}
    check("a company IP with the own email domain is verified and sent on",
          response.status_code == 201 and body.get("verification_status") == "verified"
          and body.get("decision") != "auto_rejected", f"(got {response.status_code}: {body})")

    response = call(red, "POST", "/api/targets/request", {"target": "203.0.113.113", "target_type": "home_ip"})
    body = response.get_json() or {}
    check("a home IP request always goes to the manual queue",
          response.status_code == 201 and body.get("decision") == "manual_queue",
          f"(got {response.status_code}: {body})")

    requests_test.insert_whitelist("203.0.113.114")
    before = request_count(user_id)
    response = call(red, "POST", "/api/targets/request", {"target": "203.0.113.114", "target_type": "home_ip"})
    check("an already authorized address needs no request",
          response.status_code == 409 and "already authorized" in error_of(response)
          and request_count(user_id) == before,
          f"(got {response.status_code}: {error_of(response)})")

    rejected = scalar("SELECT COUNT(*) FROM authorization_requests WHERE user_id = ? AND decision = 'auto_rejected'",
                      (user_id,))
    check("none of these mistakes was recorded as a rejection", rejected == 0, f"(rejections: {rejected})")


def run_host_guard(clients, scan_ids, log_ids):
    print("\n[2] Platform host protection")
    saved = (host_guard.local_addresses, autopwn.is_ip_whitelisted, autopwn.start_pipeline, autopwn.run_recon)
    host_guard.local_addresses = lambda: frozenset({"203.0.113.3", "203.0.113.5", "203.0.113.200"})
    autopwn.is_ip_whitelisted = lambda ip: True
    autopwn.start_pipeline = lambda *args, **kwargs: "never-started"
    autopwn.run_recon = lambda *args, **kwargs: 1
    try:
        body = {"target_ip": "203.0.113.200", "authorization_confirmed": True}
        for path in ("/api/scan", "/api/pipeline/start", "/api/authorize"):
            response = call(clients["adm"], "POST", path, body)
            check(f"{path} refuses the platform host",
                  response.status_code == 403 and "platform host" in error_of(response),
                  f"(got {response.status_code}: {error_of(response)})")

        response = call(clients["sd"], "POST", "/api/remediate", {"scan_id": scan_ids["sd"]})
        check("remediation of the platform host is blocked",
              response.status_code == 403 and "platform host" in error_of(response),
              f"(got {response.status_code}: {error_of(response)})")

        response = call(clients["sd"], "POST", f"/api/remediation/approve/{log_ids['jo']}", {})
        check("approving a fix for the platform host is blocked",
              response.status_code == 403 and "platform host" in error_of(response),
              f"(got {response.status_code}: {error_of(response)})")

        response = call(clients["jo"], "POST", "/api/targets/request",
                        {"target": "203.0.113.200", "target_type": "home_ip"})
        check("a request for the platform host is refused",
              response.status_code == 403 and "platform host" in error_of(response),
              f"(got {response.status_code}: {error_of(response)})")
    finally:
        host_guard.local_addresses, autopwn.is_ip_whitelisted, autopwn.start_pipeline, autopwn.run_recon = saved


def run_unit():
    print("\n[3] Address detection")
    check("garbage input is not a platform address", host_guard.is_platform_host("not an ip") is False)
    addresses = host_guard._read_addresses()
    check("the loopback address is detected on this machine", "127.0.0.1" in addresses,
          f"(found {sorted(addresses)[:5]})")
    check("without the override the loopback address is the platform host",
          host_guard.is_platform_host("127.0.0.1") is True)
    saved = os.environ.get("AUTOPWN_ALLOW_SELF_TARGET")
    os.environ["AUTOPWN_ALLOW_SELF_TARGET"] = "1"
    try:
        check("the override switch disables the guard", host_guard.is_platform_host("127.0.0.1") is False)
    finally:
        if saved is None:
            os.environ.pop("AUTOPWN_ALLOW_SELF_TARGET", None)
        else:
            os.environ["AUTOPWN_ALLOW_SELF_TARGET"] = saved


def main():
    backup = f"{DATABASE_PATH}.bak-rbac-request-rules-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup)
    print(f"[+] Database backup: {backup}")

    phase2.purge_markers()
    requests_test.purge_test_data()
    base.cleanup_fixtures()
    try:
        users, scan_ids = base.create_fixtures()
        clients = {key: base.login(users, key) for key in base.USER_ORDER}
        log_ids = phase2.seed_remediation(scan_ids)
        guarded(run_prechecks, users, clients)
        guarded(run_host_guard, clients, scan_ids, log_ids)
        guarded(run_unit)
    finally:
        phase2.purge_markers()
        requests_test.purge_test_data()
        leftovers = base.cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users, requests and remediation entries removed")

    print(f"\nRESULT: {base.results['pass']} passed, {base.results['fail']} failed")
    sys.exit(1 if base.results["fail"] else 0)


if __name__ == "__main__":
    main()
