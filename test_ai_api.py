"""test_ai_api.py - AI API views (Module 10, Part e)."""

import os
import shutil
import sqlite3
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from werkzeug.security import generate_password_hash

import ai_actions
import ai_api
import ai_audit
import ai_config
import ai_db

passed = 0
failed = 0
TMP = tempfile.mkdtemp(prefix="ai_api_test_")
ALL_CONNS = []
COUNTER = [0]
PASSWORD = "Correct-Horse-9"


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] %s %s" % (name, detail))


def guarded(fn):
    global failed
    try:
        fn()
    except Exception:
        failed += 1
        print("  [FAIL] section crashed: " + fn.__name__)
        traceback.print_exc()


def principal(user_id, role, is_admin=0):
    return {"user_id": user_id, "email": "u%d@test" % user_id, "role": role,
            "is_admin": is_admin, "type": "user"}


ADMIN = principal(1, "admin", 1)
SENIOR_D = principal(2, "senior_defensive")
JUNIOR_D = principal(3, "junior_defensive")
SENIOR_O = principal(5, "senior_offensive")
ADMIN_FLAG_ONLY = principal(9, "junior_offensive", 1)


def fresh():
    COUNTER[0] += 1
    conn = sqlite3.connect(os.path.join(TMP, "t%d.db" % COUNTER[0]))
    conn.row_factory = sqlite3.Row
    ai_db.ensure_schema(conn)
    ai_actions.ensure_schema(conn)
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password_hash TEXT)")
    conn.execute("CREATE TABLE two_factor (user_id INTEGER PRIMARY KEY, "
                 "enabled INTEGER NOT NULL DEFAULT 0)")
    for uid in (1, 2, 3, 5):
        conn.execute("INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)",
                     (uid, "u%d@test" % uid,
                      generate_password_hash(PASSWORD, method="pbkdf2:sha256")))
    conn.commit()
    ai_api._FAILS.clear()
    ALL_CONNS.append(conn)
    return conn


def enable(conn):
    ai_config.set_value(conn, "enabled", "1", "test")


def act(conn, risk=1, state="pending_approval", action="block_ip", target="203.0.113.9"):
    digest = ai_actions.compute_hash(1, 1, action, target, risk)
    cur = conn.execute(
        "INSERT INTO ai_actions (verdict_id, alert_id, action, target, reason, risk, state, "
        "approval_hash, expires_at) VALUES (1, 1, ?, ?, 'test', ?, ?, ?, datetime('now', '+1 day'))",
        (action, target, risk, state, digest))
    conn.commit()
    return cur.lastrowid, digest


def t_role_gate():
    print("-- role gate")
    conn = fresh()
    check("default approver roles are admin and senior_defensive",
          ai_actions.approver_roles(conn) == {"admin", "senior_defensive"},
          ai_actions.approver_roles(conn))
    aid, digest = act(conn)
    out, st = ai_api.approve_view(conn, JUNIOR_D, aid, {"expected_hash": digest})
    check("junior defensive cannot approve", st == 403 and out["reason"] == "forbidden", out)
    out, st = ai_api.approve_view(conn, SENIOR_O, aid, {"expected_hash": digest})
    check("senior offensive cannot approve", st == 403 and out["reason"] == "forbidden", out)
    check("the denial is written to the AI audit trail",
          any(e["event"] == "ai_action_denied" for e in ai_audit.recent(conn)))
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest})
    check("senior defensive passes the role gate (AI is off by default)",
          st == 409 and out["reason"] == "ai_disabled", out)
    out, st = ai_api.approve_view(conn, ADMIN_FLAG_ONLY, aid, {"expected_hash": digest})
    check("the admin flag counts as the admin role", st == 409 and out["reason"] == "ai_disabled", out)
    out, st = ai_api.approve_view(conn, SENIOR_D, 99999, {"expected_hash": digest})
    check("unknown action gives 404", st == 404 and out["reason"] == "not_found", out)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {})
    check("missing expected_hash gives 400", st == 400, out)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest, "note": 5})
    check("a non-text note gives 400", st == 400, out)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest, "note": "x" * 301})
    check("a too long note gives 400", st == 400, out)


def t_hash_and_kill_switch():
    print("-- hash binding and kill switch")
    conn = fresh()
    enable(conn)
    aid, digest = act(conn)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": "0" * 64})
    check("a wrong approval hash is refused", st == 409 and out["reason"] == "hash_mismatch", out)
    conn.execute("CREATE TABLE platform_settings (id INTEGER PRIMARY KEY, kill_switch_active INTEGER)")
    conn.execute("INSERT INTO platform_settings (id, kill_switch_active) VALUES (1, 1)")
    conn.commit()
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest})
    check("kill switch ON refuses approval with 423", st == 423 and out["reason"] == "kill_switch", out)
    conn.execute("UPDATE platform_settings SET kill_switch_active = 0")
    conn.commit()
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": "0" * 64})
    check("kill switch OFF reaches the hash check", out["reason"] == "hash_mismatch", out)
    conn.execute("DROP TABLE platform_settings")
    conn.execute("CREATE TABLE platform_settings (id INTEGER PRIMARY KEY)")
    conn.commit()
    check("an unreadable kill switch counts as ON (fail safe)",
          ai_config.kill_switch_active(conn) is True)
    conn.execute("DROP TABLE platform_settings")
    conn.commit()
    check("a missing kill switch table counts as OFF",
          ai_config.kill_switch_active(conn) is False)


def t_step_up():
    print("-- step-up confirmation")
    conn = fresh()
    enable(conn)
    aid, digest = act(conn, risk=3)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest})
    check("high risk without password asks for it (428)",
          st == 428 and out["reason"] == "step_up_required" and out["needs_code"] is False, out)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest, "password": "nope"})
    check("a wrong password is refused (403)", st == 403 and out["reason"] == "step_up_failed", out)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid,
                                  {"expected_hash": "0" * 64, "password": PASSWORD})
    check("the right password passes step-up and reaches the hash check",
          st == 409 and out["reason"] == "hash_mismatch", out)
    low, low_hash = act(conn, risk=1)
    out, st = ai_api.approve_view(conn, SENIOR_D, low, {"expected_hash": "0" * 64})
    check("low risk needs no password", out["reason"] == "hash_mismatch", out)

    conn = fresh()
    enable(conn)
    aid, digest = act(conn, risk=3)
    for _ in range(5):
        ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest, "password": "bad"})
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest, "password": PASSWORD})
    check("5 wrong passwords lock the step-up (429)",
          st == 429 and out["reason"] == "step_up_locked", out)
    out, st = ai_api.approve_view(conn, ADMIN, aid, {"expected_hash": "0" * 64, "password": PASSWORD})
    check("the lock is per user", out["reason"] == "hash_mismatch", out)

    conn = fresh()
    enable(conn)
    conn.execute("INSERT INTO two_factor (user_id, enabled) VALUES (2, 1)")
    conn.commit()
    aid, digest = act(conn, risk=3)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid, {"expected_hash": digest, "password": PASSWORD})
    check("two-factor users must also send a code", st == 428 and out["needs_code"] is True, out)
    out, st = ai_api.approve_view(conn, SENIOR_D, aid,
                                  {"expected_hash": digest, "password": PASSWORD, "code": "123456"})
    check("a wrong two-factor code is refused", st == 403 and out["reason"] == "step_up_failed", out)


def t_reject_rollback():
    print("-- reject and rollback")
    conn = fresh()
    aid, digest = act(conn)
    out, st = ai_api.reject_view(conn, JUNIOR_D, aid, {})
    check("junior cannot reject", st == 403 and out["reason"] == "forbidden", out)
    out, st = ai_api.reject_view(conn, SENIOR_D, aid, {"note": "not needed"})
    check("senior can reject", st == 200 and out["state"] == "rejected", out)
    out, st = ai_api.reject_view(conn, SENIOR_D, aid, {})
    check("a second rejection gives 409", st == 409 and out["reason"] == "not_pending", out)
    out, st = ai_api.reject_view(conn, SENIOR_D, 99999, {})
    check("reject of an unknown action gives 404", st == 404, out)
    out, st = ai_api.reject_view(conn, SENIOR_D, aid, {"note": "y" * 301})
    check("reject with a too long note gives 400", st == 400, out)
    pend, _ = act(conn)
    out, st = ai_api.rollback_view(conn, SENIOR_D, pend, {})
    check("a pending action cannot be rolled back", st == 409 and out["reason"] == "not_rollbackable", out)
    out, st = ai_api.rollback_view(conn, JUNIOR_D, pend, {})
    check("junior cannot roll back", st == 403, out)
    out, st = ai_api.rollback_view(conn, SENIOR_D, 99999, {})
    check("rollback of an unknown action gives 404", st == 404, out)


def t_list_detail():
    print("-- list and detail")
    conn = fresh()
    a1, _ = act(conn)
    act(conn, state="rejected")
    act(conn, risk=3)
    out, st = ai_api.list_view(conn, SENIOR_D, {})
    check("list returns all actions", st == 200 and len(out["actions"]) == 3, out)
    check("list says the senior can decide", out["can_decide"] is True)
    check("every row carries its approval hash", all(r.get("approval_hash") for r in out["actions"]))
    check("undo data is never exposed", all("undo_data" not in r for r in out["actions"]))
    out, st = ai_api.list_view(conn, JUNIOR_D, {})
    check("list says the junior cannot decide", out["can_decide"] is False)
    out, st = ai_api.list_view(conn, SENIOR_D, {"state": "pending_approval"})
    check("state filter works", len(out["actions"]) == 2, out)
    out, st = ai_api.list_view(conn, SENIOR_D, {"state": "bogus"})
    check("unknown state gives 400", st == 400)
    out, st = ai_api.list_view(conn, SENIOR_D, {"alert_id": "abc"})
    check("bad alert_id gives 400", st == 400)
    out, st = ai_api.list_view(conn, SENIOR_D, {"limit": "1"})
    check("limit works", len(out["actions"]) == 1)
    out, st = ai_api.list_view(conn, SENIOR_D, {"limit": "abc"})
    check("a bad limit falls back to the default", st == 200 and len(out["actions"]) == 3)
    out, st = ai_api.detail_view(conn, SENIOR_D, 99999)
    check("detail of an unknown action gives 404", st == 404)
    out, st = ai_api.detail_view(conn, SENIOR_D, a1)
    check("detail returns the action and its verdict slot",
          st == 200 and out["action"]["id"] == a1 and "verdict" in out
          and "undo_data" not in out["action"], out)


def t_config_status():
    print("-- config, status, audit")
    conn = fresh()
    out, st = ai_api.config_view(conn, JUNIOR_D)
    check("any defensive role can read the settings", st == 200 and "mode" in out["settings"])
    out, st = ai_api.config_update(conn, ADMIN, {"min_severity": "high", "enabled": True})
    check("admin can change settings", st == 200 and ai_config.get(conn, "min_severity") == "high"
          and ai_config.get(conn, "enabled") == "1", out)
    out, st = ai_api.config_update(conn, ADMIN, {"nope": "1"})
    check("an unknown setting gives 400", st == 400)
    out, st = ai_api.config_update(conn, ADMIN, {"min_severity": "banana"})
    check("an invalid value gives 400", st == 400 and ai_config.get(conn, "min_severity") == "high")
    out, st = ai_api.config_update(conn, ADMIN, {"min_severity": "low", "dedupe_hours": "abc"})
    check("one bad value changes nothing (atomic)",
          st == 400 and ai_config.get(conn, "min_severity") == "high", out)
    out, st = ai_api.config_update(conn, ADMIN, {"approver_roles": "admin,junior_defensive"})
    check("junior roles cannot be made approvers", st == 400, out)
    out, st = ai_api.config_update(conn, ADMIN, {"approver_roles": "admin"})
    check("approver roles can be narrowed", st == 200 and ai_actions.approver_roles(conn) == {"admin"}, out)
    out, st = ai_api.config_update(conn, ADMIN, {})
    check("an empty update gives 400", st == 400)
    out, st = ai_api.status_view(conn, SENIOR_D)
    check("status has AI, actions and chain parts",
          st == 200 and {"ai", "actions", "audit_chain", "approver_roles"} <= set(out), list(out))
    check("status says the chain is intact", out["audit_chain"]["intact"] is True)
    out, st = ai_api.audit_view(conn, SENIOR_D, {"limit": "5"})
    check("audit view returns entries", st == 200 and out["intact"] is True and len(out["entries"]) >= 1)
    out, st = ai_api.verdicts_view(conn, SENIOR_D, {})
    check("verdicts view works on an empty table", st == 200 and out["verdicts"] == [])
    out, st = ai_api.analyze_view(conn, JUNIOR_D, 1, {})
    check("junior cannot start an AI analysis", st == 403)


def t_wiring():
    print("-- wiring")
    source = open(os.path.join(HERE, "ai_api.py")).read().splitlines()
    routes, unguarded = 0, []
    for index, line in enumerate(source):
        if line.startswith("@ai_bp.route"):
            routes += 1
            nxt = source[index + 1] if index + 1 < len(source) else ""
            if "user_access_required" not in nxt and "admin_user_required" not in nxt:
                unguarded.append(line)
    check("ai_api defines 12 routes", routes == 12, routes)
    check("every AI route has an access decorator", not unguarded, unguarded)
    app_src = open(os.path.join(HERE, "app.py")).read()
    check("app.py registers ai_bp", "register_blueprint(ai_bp)" in app_src)
    audit_src = open(os.path.join(HERE, "audit_routes.py")).read()
    check("the public landing and contact routes are in the audit list",
          '"/home"' in audit_src and '"/contact/submit"' in audit_src)
    check("run_tests.sh runs this suite",
          " test_ai_api" in open(os.path.join(HERE, "run_tests.sh")).read())
    check("api_catalog has the AI group", "/api/ai" in open(os.path.join(HERE, "api_catalog.py")).read())


for section in (t_role_gate, t_hash_and_kill_switch, t_step_up, t_reject_rollback,
                t_list_detail, t_config_status, t_wiring):
    guarded(section)

print("-- audit integrity")
check("every AI audit chain is intact", all(ai_audit.verify_chain(c)[0] for c in ALL_CONNS))

for c in ALL_CONNS:
    c.close()
shutil.rmtree(TMP, ignore_errors=True)
print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
