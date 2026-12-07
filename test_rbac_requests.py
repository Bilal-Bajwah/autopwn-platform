"""
test_rbac_requests.py - Tests for target authorization: whitelist validation, expiry and
revocation, admin approval, automatic approval and the request endpoints.

Reuses the fixtures of test_rbac.py. DNS lookups are replaced by a fake resolver and every
address used is in the reserved 203.0.113.0/24 documentation range. All test data is removed
afterwards.
"""

import shutil
import sys
from datetime import datetime, timedelta

import dns.resolver

import decision_engine
import test_rbac as base
from config import DATABASE_PATH
from database import get_connection
from scanner.authorization import is_ip_whitelisted

check = base.check
call = base.call


def guarded(section, *args):
    """Runs one test section; a crash is reported as a failed check instead of aborting the suite."""
    try:
        section(*args)
    except Exception as exc:
        base.results["fail"] += 1
        print(f"  FAIL  {section.__name__} crashed: {type(exc).__name__}: {exc}")


def run_sql(query, params=()):
    conn = get_connection()
    try:
        cursor = conn.execute(query, params)
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def scalar(query, params=()):
    conn = get_connection()
    try:
        row = conn.execute(query, params).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def insert_request(user_id, target, decision="manual_queue", expires_at=None,
                   age="+0 seconds", target_type="home_ip"):
    return run_sql(
        "INSERT INTO authorization_requests "
        "(user_id, target, target_type, verification_method, decision, expires_at, created_at) "
        "VALUES (?, ?, ?, 'manual_review', ?, ?, datetime('now', ?))",
        (user_id, target, target_type, decision, expires_at, age))


def insert_whitelist(address, request_id=None):
    return run_sql(
        "INSERT INTO whitelisted_targets (ip_or_cidr, added_at, note, user_id, authorization_request_id) "
        "VALUES (?, ?, ?, NULL, ?)",
        (address, datetime.utcnow().isoformat(), "rbac test", request_id))


def decision_of(request_id):
    return scalar("SELECT decision FROM authorization_requests WHERE id = ?", (request_id,))


def purge_test_data():
    conn = get_connection()
    try:
        ids = [row["id"] for row in conn.execute(
            "SELECT id FROM users WHERE email LIKE ?", (f"%@{base.EMAIL_DOMAIN}",)).fetchall()]
        for uid in ids:
            conn.execute("DELETE FROM verification_tokens WHERE user_id = ?", (uid,))
            conn.execute("DELETE FROM authorization_requests WHERE user_id = ?", (uid,))
            conn.execute("DELETE FROM anomaly_flags WHERE user_id = ?", (uid,))
            conn.execute("DELETE FROM scan_activity_log WHERE user_id = ?", (uid,))
        conn.execute(
            "DELETE FROM authorization_requests WHERE user_id NOT IN (SELECT id FROM users) "
            "AND (target LIKE '203.0.113.%' OR target LIKE '%.test.invalid')")
        conn.execute("DELETE FROM whitelisted_targets WHERE ip_or_cidr LIKE '203.0.113.%'")
        conn.commit()
    finally:
        conn.close()


class FakeRecord:
    def __init__(self, address):
        self.address = address

    def __str__(self):
        return self.address


def install_fake_dns(table):
    original = dns.resolver.resolve

    def fake_resolve(domain, record_type, lifetime=None):
        if domain not in table:
            raise dns.resolver.NXDOMAIN()
        return [FakeRecord(address) for address in table[domain]]

    dns.resolver.resolve = fake_resolve
    return original


def run_whitelist_validation(clients):
    print("\n[1] Whitelist validation and removal")
    admin = clients["adm"]
    cases = [
        ("the whole internet cannot be whitelisted", "0.0.0.0/0"),
        ("very broad ranges are rejected", "10.0.0.0/8"),
        ("loopback addresses are rejected", "127.0.0.1"),
        ("link-local ranges are rejected", "169.254.10.0/24"),
        ("text is rejected", "not-an-ip"),
    ]
    for label, value in cases:
        status = call(admin, "POST", "/api/whitelist", {"ip_or_cidr": value}).status_code
        check(label, status == 400, f"(got {status})")
    status = call(admin, "POST", "/api/whitelist", {"ip_or_cidr": 12345}).status_code
    check("a non-text value is rejected", status == 400, f"(got {status})")

    response = call(admin, "POST", "/api/whitelist", {"ip_or_cidr": "203.0.113.5/24", "note": "rbac test"})
    count = scalar("SELECT COUNT(*) FROM whitelisted_targets WHERE ip_or_cidr = '203.0.113.0/24'")
    check("a range is normalized and stored", response.status_code == 201 and count == 1,
          f"(got {response.status_code}, rows {count})")
    status = call(admin, "POST", "/api/whitelist", {"ip_or_cidr": "203.0.113.5/24"}).status_code
    check("duplicate entries are rejected", status == 400, f"(got {status})")

    entry_id = scalar("SELECT id FROM whitelisted_targets WHERE ip_or_cidr = '203.0.113.0/24'")
    check("non-admin cannot remove entries",
          call(clients["so"], "DELETE", f"/api/whitelist/{entry_id}").status_code == 403)
    check("the entry authorizes scans while it exists", is_ip_whitelisted("203.0.113.9") is True)
    check("administrator removes an entry",
          call(admin, "DELETE", f"/api/whitelist/{entry_id}").status_code == 200)
    check("a removed entry no longer authorizes scans", is_ip_whitelisted("203.0.113.9") is False)
    check("removing a missing entry returns 404",
          call(admin, "DELETE", "/api/whitelist/99999999").status_code == 404)


def run_expiry(users, clients):
    print("\n[2] Expiry and revocation")
    owner = users["jo"]["id"]
    future = (datetime.utcnow() + timedelta(days=30)).isoformat()
    past = (datetime.utcnow() - timedelta(days=1)).isoformat()
    address = "203.0.113.50"

    request_id = insert_request(owner, address, decision="admin_approved", expires_at=future)
    insert_whitelist(address, request_id)
    check("an approved, unexpired request authorizes the target", is_ip_whitelisted(address) is True)

    run_sql("UPDATE authorization_requests SET expires_at = ? WHERE id = ?", (past, request_id))
    check("an expired authorization no longer counts", is_ip_whitelisted(address) is False)

    run_sql("UPDATE authorization_requests SET expires_at = ?, decision = 'admin_rejected' WHERE id = ?",
            (future, request_id))
    check("a revoked authorization no longer counts", is_ip_whitelisted(address) is False)

    insert_whitelist("203.0.113.51")
    check("manual entries never expire", is_ip_whitelisted("203.0.113.51") is True)

    rows = call(clients["adm"], "GET", "/api/whitelist").get_json() or []
    linked = [row for row in rows if row.get("ip_or_cidr") == address]
    check("the whitelist listing exposes the request state",
          bool(linked) and linked[0].get("request_decision") == "admin_rejected" and "expires_at" in linked[0])


def run_approval(users, clients):
    print("\n[3] Administrator approval")
    admin = clients["adm"]
    owner, other = users["jo"]["id"], users["jo2"]["id"]
    original = install_fake_dns({"lab.test.invalid": ["203.0.113.70"], "loop.test.invalid": ["127.0.0.1"]})
    try:
        queued = insert_request(owner, "203.0.113.61")
        response = call(admin, "POST", f"/api/admin/queue/{queued}/approve", {"note": "rbac test"})
        body = response.get_json() or {}
        check("administrator approves a queued request",
              response.status_code == 200 and body.get("whitelisted") == ["203.0.113.61"],
              f"(got {response.status_code}: {body})")
        check("the approved target is authorized for scanning", is_ip_whitelisted("203.0.113.61") is True)
        linked = scalar("SELECT authorization_request_id FROM whitelisted_targets WHERE ip_or_cidr = ?",
                        ("203.0.113.61",))
        check("the whitelist entry is linked to the request", linked == queued)
        check("approving a decided request is a conflict",
              call(admin, "POST", f"/api/admin/queue/{queued}/approve", {}).status_code == 409)
        check("an approved request cannot be rejected",
              call(admin, "POST", f"/api/admin/queue/{queued}/reject", {"note": "x"}).status_code == 409)

        domain = insert_request(owner, "lab.test.invalid", target_type="domain")
        response = call(admin, "POST", f"/api/admin/queue/{domain}/approve", {})
        check("a domain is whitelisted by the addresses it resolves to",
              response.status_code == 200 and is_ip_whitelisted("203.0.113.70") is True,
              f"(got {response.status_code}: {response.get_json()})")

        loopback = insert_request(owner, "loop.test.invalid", target_type="domain")
        response = call(admin, "POST", f"/api/admin/queue/{loopback}/approve", {})
        check("a domain pointing at a forbidden address cannot be approved",
              response.status_code == 422 and decision_of(loopback) == "manual_queue",
              f"(got {response.status_code}: {response.get_json()})")

        missing = insert_request(owner, "missing.test.invalid", target_type="domain")
        response = call(admin, "POST", f"/api/admin/queue/{missing}/approve", {})
        check("an unresolvable domain cannot be approved", response.status_code == 422,
              f"(got {response.status_code})")

        manual_ip = "203.0.113.80"
        insert_whitelist(manual_ip)
        shared = insert_request(other, manual_ip)
        response = call(admin, "POST", f"/api/admin/queue/{shared}/approve", {})
        check("approving an already whitelisted address succeeds", response.status_code == 200,
              f"(got {response.status_code}: {response.get_json()})")
        linked = scalar("SELECT authorization_request_id FROM whitelisted_targets WHERE ip_or_cidr = ?",
                        (manual_ip,))
        check("manual entries keep their permanent status", linked is None)

        pending = insert_request(other, "203.0.113.81")
        check("rejecting needs a reason",
              call(admin, "POST", f"/api/admin/queue/{pending}/reject", {}).status_code == 400)
        response = call(admin, "POST", f"/api/admin/queue/{pending}/reject", {"note": "rbac test"})
        check("administrator rejects a queued request",
              response.status_code == 200 and decision_of(pending) == "admin_rejected",
              f"(got {response.status_code}: {response.get_json()})")
        check("a rejected target stays unauthorized", is_ip_whitelisted("203.0.113.81") is False)

        for key in ("so", "jo", "sd"):
            status = call(clients[key], "POST", f"/api/admin/queue/{pending}/approve", {}).status_code
            check(f"{key} cannot approve requests", status == 403, f"(got {status})")
    finally:
        dns.resolver.resolve = original


def run_auto_approval(users):
    print("\n[4] Automatic approval")
    owner = users["jo"]["id"]
    original_decide = decision_engine.decide
    original_dns = install_fake_dns({"auto.test.invalid": ["203.0.113.90"]})
    decision_engine.decide = lambda score, req: "auto_approved"
    try:
        plain = insert_request(owner, "203.0.113.91", decision="pending")
        outcome = decision_engine.evaluate_request(plain)
        check("automatic approval no longer crashes",
              outcome is not None and outcome["decision"] == "auto_approved", f"(got {outcome})")
        check("an auto-approved target is whitelisted", is_ip_whitelisted("203.0.113.91") is True)
        check("automatic approval stores an expiry",
              scalar("SELECT expires_at FROM authorization_requests WHERE id = ?", (plain,)) is not None)

        domain = insert_request(owner, "auto.test.invalid", target_type="domain", decision="pending")
        outcome = decision_engine.evaluate_request(domain)
        check("an auto-approved domain is whitelisted by its addresses",
              outcome["decision"] == "auto_approved" and is_ip_whitelisted("203.0.113.90") is True,
              f"(got {outcome})")

        broken = insert_request(owner, "gone.test.invalid", target_type="domain", decision="pending")
        outcome = decision_engine.evaluate_request(broken)
        check("an unresolvable domain is downgraded to manual review",
              outcome["decision"] == "manual_queue" and decision_of(broken) == "manual_queue",
              f"(got {outcome})")
    finally:
        decision_engine.decide = original_decide
        dns.resolver.resolve = original_dns


def run_timeouts(users):
    print("\n[5] Queue timeout")
    owner = users["jo2"]["id"]
    hours = decision_engine.QUEUE_TIMEOUT_HOURS
    fresh = insert_request(owner, "203.0.113.95", age=f"-{max(hours - 1, 0)} hours")
    stale = insert_request(owner, "203.0.113.96", age=f"-{hours + 1} hours")
    decision_engine.apply_queue_timeouts()
    check("a request inside the timeout window stays queued", decision_of(fresh) == "manual_queue")
    check("a request past the timeout is rejected automatically", decision_of(stale) == "auto_rejected")


def run_request_endpoints(users, clients):
    print("\n[6] Request endpoints")
    red, admin = clients["jo"], clients["adm"]
    response = call(red, "POST", "/api/targets/request", {"target": "lab.test.invalid", "target_type": "domain"})
    body = response.get_json() or {}
    check("a domain request is created with DNS instructions",
          response.status_code == 201 and "instructions" in body, f"(got {response.status_code}: {body})")
    request_id = body.get("request_id")

    response = call(red, "GET", f"/api/targets/{request_id}/instructions")
    data = response.get_json() or {}
    expected_value = (body.get("instructions") or {}).get("record_value")
    check("the owner can read the DNS record again",
          response.status_code == 200 and data.get("record_name") == "_autopwn-verify.lab.test.invalid"
          and data.get("record_value") == expected_value, f"(got {response.status_code}: {data})")
    check("other users cannot read the instructions",
          call(clients["jo2"], "GET", f"/api/targets/{request_id}/instructions").status_code == 404)
    check("blue team cannot read the instructions",
          call(clients["jd"], "GET", f"/api/targets/{request_id}/instructions").status_code == 403)

    home = call(red, "POST", "/api/targets/request", {"target": "203.0.113.97", "target_type": "home_ip"})
    home_id = (home.get_json() or {}).get("request_id")
    check("a request without DNS verification has no instructions",
          call(red, "GET", f"/api/targets/{home_id}/instructions").status_code == 400)

    response = call(admin, "GET", "/api/admin/requests?limit=500")
    rows = response.get_json() or []
    check("administrator can list every request",
          response.status_code == 200 and any(row["id"] == request_id for row in rows)
          and all("email" in row for row in rows))
    check("an unknown decision filter is rejected",
          call(admin, "GET", "/api/admin/requests?decision=bogus").status_code == 400)
    filtered = call(admin, "GET", "/api/admin/requests?decision=admin_approved&limit=500").get_json() or []
    check("the decision filter works", all(row["decision"] == "admin_approved" for row in filtered))
    for key in ("so", "jo", "sd"):
        status = call(clients[key], "GET", "/api/admin/requests").status_code
        check(f"{key} cannot list all requests", status == 403, f"(got {status})")


def main():
    backup = f"{DATABASE_PATH}.bak-rbac-requests-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup)
    print(f"[+] Database backup: {backup}")

    purge_test_data()
    base.cleanup_fixtures()
    try:
        users, _ = base.create_fixtures()
        clients = {key: base.login(users, key) for key in base.USER_ORDER}
        guarded(run_whitelist_validation, clients)
        guarded(run_expiry, users, clients)
        guarded(run_approval, users, clients)
        guarded(run_auto_approval, users)
        guarded(run_timeouts, users)
        guarded(run_request_endpoints, users, clients)
    finally:
        purge_test_data()
        leftovers = base.cleanup_fixtures()
        if leftovers:
            print(f"\n[!] {leftovers} test user(s) could not be deleted and were set to 'banned'.")
        else:
            print("\n[+] Test users, requests and whitelist entries removed")

    print(f"\nRESULT: {base.results['pass']} passed, {base.results['fail']} failed")
    sys.exit(1 if base.results["fail"] else 0)


if __name__ == "__main__":
    main()
