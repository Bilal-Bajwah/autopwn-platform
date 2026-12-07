import sqlite3
import sys
import traceback

import decision_engine as de

passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name)


def make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE authorization_requests ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, "
        "decision TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
    )
    return conn


def req(target_type, status):
    return {"target_type": target_type, "verification_status": status}


def usr(uid=1, trust=50, role="junior_offensive", created_at="2026-11-20 00:00:00"):
    return {"id": uid, "trust_score": trust, "role": role, "created_at": created_at}


def run():
    conn = make_conn()
    score = de.compute_risk_score

    check("verified domain, new junior account = 90", score(req("domain", "verified"), usr(), conn) == 90)
    check("verified company_ip = 85", score(req("company_ip", "verified"), usr(), conn) == 85)
    check("verified lab_ip = 80", score(req("lab_ip", "verified"), usr(), conn) == 80)
    check("senior role adds 5", score(req("domain", "verified"), usr(role="senior_offensive"), conn) == 95)

    s_new = score(req("domain", "verified"), usr(created_at="2026-11-20 00:00:00"), conn)
    s_old = score(req("domain", "verified"), usr(created_at="2020-01-01 00:00:00"), conn)
    s_none = score(req("domain", "verified"), usr(created_at=None), conn)
    check("account age has no effect on the score", s_new == s_old == s_none)

    check("unverified domain = 40", score(req("domain", "unverified"), usr(), conn) == 40)
    check("failed lab_ip = 10", score(req("lab_ip", "failed"), usr(), conn) == 10)
    check("home_ip verified is capped at 50", score(req("home_ip", "verified"), usr(), conn) == 50)
    check("score is clamped to 100", score(req("domain", "verified"), usr(trust=100, role="senior_offensive"), conn) == 100)
    check("score is clamped to 0", score(req("domain", "failed"), usr(trust=0), conn) == 0)

    conn.execute("INSERT INTO authorization_requests (user_id, decision) VALUES (7, 'auto_rejected')")
    conn.execute("INSERT INTO authorization_requests (user_id, decision) VALUES (7, 'admin_rejected')")
    conn.execute("INSERT INTO authorization_requests (user_id, decision) VALUES (8, 'admin_approved')")
    conn.commit()
    check("two recent rejections subtract 20", score(req("domain", "verified"), usr(uid=7), conn) == 70)
    check("an approved request is not counted as abuse", score(req("domain", "verified"), usr(uid=8), conn) == 90)

    check("decide: 80 verified is auto_approved", de.decide(80, req("domain", "verified")) == "auto_approved")
    check("decide: 79 verified goes to manual_queue", de.decide(79, req("domain", "verified")) == "manual_queue")
    check("decide: 20 is auto_rejected", de.decide(20, req("lab_ip", "unverified")) == "auto_rejected")
    check("decide: home_ip always manual_queue", de.decide(100, req("home_ip", "verified")) == "manual_queue")
    check("decide: failed always auto_rejected", de.decide(100, req("domain", "failed")) == "auto_rejected")

    with open("decision_engine.py") as handle:
        check("source no longer contains account-age logic", "age_days" not in handle.read())
    conn.close()


try:
    run()
except Exception:
    failed += 1
    print("  [FAIL] test crashed")
    traceback.print_exc()

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
