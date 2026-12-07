"""Regression suite for Module 10.4: AI action approval workflow."""

import json
import os
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ai_actions
import ai_audit
import ai_config
import ai_db
import ai_provider
import ai_triage

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL: %s %s" % (name, detail))


TMP = tempfile.mkdtemp(prefix="ai_actions_")
STATE = {"db": 0, "alert": 0, "path": ""}
ALL_CONNS = []

SCHEMA_ALL = """
CREATE TABLE soc_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
    status TEXT NOT NULL DEFAULT 'new'
        CHECK(status IN ('new','investigating','resolved','false_positive')),
    target TEXT, user_id INTEGER, scan_id INTEGER, detail TEXT, mitre TEXT,
    dedup_key TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1, assigned_to INTEGER,
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, resolved_at TIMESTAMP);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, user_id INTEGER,
    target TEXT, decision TEXT, reason TEXT, decided_by TEXT NOT NULL DEFAULT 'x',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE soc_response_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL, action TEXT NOT NULL,
    status TEXT NOT NULL, mode TEXT NOT NULL, detail TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE soc_alert_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL, user_id INTEGER,
    note TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE users (
    id INTEGER PRIMARY KEY, email TEXT, role TEXT, is_active INTEGER NOT NULL DEFAULT 1,
    password_hash TEXT);
CREATE TABLE remediation_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, status TEXT NOT NULL, target_ip TEXT);
"""


def fresh(enabled=True):
    STATE["db"] += 1
    STATE["path"] = os.path.join(TMP, "t%d.db" % STATE["db"])
    conn = ai_db.connect(STATE["path"])
    conn.executescript(SCHEMA_ALL)
    conn.execute("INSERT INTO users VALUES (5, 'emp@x.io', 'employee', 1, 'hash-employee')")
    conn.execute("INSERT INTO users VALUES (1, 'admin@x.io', 'admin', 1, 'hash-admin')")
    conn.commit()
    ai_actions.ensure_schema(conn)
    if enabled:
        ai_config.set_value(conn, "enabled", "1", "tester")
    ALL_CONNS.append(conn)
    return conn


def add_alert(conn, sev="high", detail="10 failed logins from 203.0.113.9"):
    STATE["alert"] += 1
    cur = conn.execute(
        "INSERT INTO soc_alerts (rule_id, title, severity, status, target, detail, dedup_key) "
        "VALUES ('failed_logins', 'Brute force', ?, 'new', '10.0.0.5', ?, ?)",
        (sev, detail, "k%d" % STATE["alert"]))
    conn.commit()
    return cur.lastrowid


def vp(**over):
    data = {"verdict": "true_positive", "confidence": 90, "severity": "high",
            "summary": "Brute force.", "explanation": "Many failures.",
            "attack_vector": "Weak password", "mitre": ["T1110"],
            "indicators": [{"type": "ip", "value": "203.0.113.9"}],
            "recommended_actions": [], "email_summary": "Brute force.",
            "injection_suspected": False}
    data.update(over)
    return data


class Stub(ai_provider.Provider):
    name = "mock"
    model = "stub"

    def __init__(self, payload):
        self.payload = payload

    def complete(self, system, user, max_tokens=900, timeout=30):
        return ai_provider.ProviderResult(
            text=json.dumps(self.payload), input_tokens=100, output_tokens=50,
            model="stub", provider="mock")


def act(name, target="", reason="r"):
    return {"action": name, "reason": reason, "target": target}


def scenario(conn, actions, detail="10 failed logins from 203.0.113.9"):
    aid = add_alert(conn, detail=detail)
    r = ai_triage.triage_alert(conn, aid, Stub(vp(recommended_actions=actions)), force=True)
    return aid, r["verdict_id"]


def pending(conn, actions, detail="10 failed logins from 203.0.113.9"):
    aid, vid = scenario(conn, actions, detail)
    p = ai_actions.propose_actions(conn, vid)
    return aid, vid, p, (p["action_ids"][0] if p["action_ids"] else None)


def hash_of(conn, action_id):
    return ai_actions.get_action(conn, action_id)["approval_hash"]


def state_of(conn, action_id):
    return ai_actions.get_action(conn, action_id)["state"]


def set_log_status(log_id, status):
    other = sqlite3.connect(STATE["path"])
    other.execute("UPDATE remediation_log SET status = ? WHERE id = ?", (status, log_id))
    other.commit()
    other.close()


class FakeSR:
    @staticmethod
    def _is_platform_host(addr):
        return addr == "10.9.9.9"

    @staticmethod
    def _is_whitelisted(addr):
        return addr == "10.8.8.8"

    @staticmethod
    def _pause_user(user_id, reason):
        other = sqlite3.connect(STATE["path"])
        other.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_id,))
        other.commit()
        other.close()


class NoopSR(FakeSR):
    @staticmethod
    def _pause_user(user_id, reason):
        return None


class FakeEngine:
    mode = "apply"
    calls = []

    @classmethod
    def approve_and_apply(cls, log_id, target_ip, approved_by):
        cls.calls.append(("apply", log_id, target_ip, approved_by))
        if cls.mode == "crash":
            raise RuntimeError("engine crashed")
        set_log_status(log_id, {"apply": "applied", "fail": "failed", "dry": "dry_run"}[cls.mode])

    @classmethod
    def rollback_fix(cls, log_id, target_ip, by):
        cls.calls.append(("rollback", log_id, target_ip, by))
        set_log_status(log_id, "rolled_back")


ai_actions._load_soc_response = lambda: FakeSR
ai_actions._load_remediation_engine = lambda: FakeEngine
BLOCK = act("block_ip", "203.0.113.9", "brute force source")
H = "bilal"
R = "senior_defensive"

# ------------------------------------------------------------------ schema, settings, hash
c = fresh()
try:
    ai_actions.ensure_schema(c)
    ai_actions.ensure_schema(c)
    ok = True
except Exception:
    ok = False
check("schema idempotent", ok)
check("default ttl", ai_config.get(c, "approval_ttl_hours") == "24")
check("default roles", ai_config.get(c, "approver_roles") == "admin,senior_defensive")
check("default block hours", ai_config.get(c, "ip_block_hours") == "24")
check("roles normalised", ai_config.set_value(c, "approver_roles", " Admin , SOC_Lead ,admin", "t") == "admin,soc_lead")
try:
    ai_config.set_value(c, "approver_roles", "bad role!", "t")
    bad = False
except ValueError:
    bad = True
check("bad roles rejected", bad)
try:
    ai_config.set_value(c, "approval_ttl_hours", "0", "t")
    bad = False
except ValueError:
    bad = True
check("ttl zero rejected", bad)
ai_config.set_value(c, "approver_roles", "admin,senior_defensive", "t")
check("approver roles set", ai_actions.approver_roles(c) == {"admin", "senior_defensive"})
h1 = ai_actions.compute_hash(1, 2, "block_ip", "1.2.3.4", 2)
check("hash deterministic", h1 == ai_actions.compute_hash(1, 2, "block_ip", "1.2.3.4", 2) and len(h1) == 64)
check("hash binds target", h1 != ai_actions.compute_hash(1, 2, "block_ip", "1.2.3.5", 2))
check("hash binds action", h1 != ai_actions.compute_hash(1, 2, "suspend_account", "1.2.3.4", 2))
check("hash binds verdict", h1 != ai_actions.compute_hash(9, 2, "block_ip", "1.2.3.4", 2))
saved_key = os.environ.get("AUTOPWN_SECRET_KEY")
os.environ["AUTOPWN_SECRET_KEY"] = "another-secret"
check("hash depends on secret", h1 != ai_actions.compute_hash(1, 2, "block_ip", "1.2.3.4", 2))
if saved_key is None:
    del os.environ["AUTOPWN_SECRET_KEY"]
else:
    os.environ["AUTOPWN_SECRET_KEY"] = saved_key

# ------------------------------------------------------------------ proposals
c = fresh()
aid, vid = scenario(c, [BLOCK, act("monitor", "", "watch")])
p = ai_actions.propose_actions(c, vid)
check("propose creates pending and completed", p["created"] == 1 and p["completed"] == 1
      and len(p["action_ids"]) == 2, p)
a = ai_actions.get_action(c, p["action_ids"][0])
check("pending row fields", a["state"] == "pending_approval" and a["risk"] == 2
      and a["action"] == "block_ip" and a["target"] == "203.0.113.9" and a["expires_at"], a)
check("pending hash present", len(a["approval_hash"]) == 64)
check("undo data not exposed", "undo_data" not in a)
m = ai_actions.get_action(c, p["action_ids"][1])
check("no-approval action completed", m["state"] == "completed" and m["requires_approval"] == 0)
p2 = ai_actions.propose_actions(c, vid)
check("duplicate proposals skipped", p2["created"] == 0 and p2["completed"] == 0 and p2["skipped"] == 2, p2)
check("propose missing verdict", ai_actions.propose_actions(c, 9999).get("error") == "verdict_not_found")
c.execute("UPDATE soc_alerts SET status = 'resolved' WHERE id = ?", (aid,))
c.commit()
aid3, vid3 = scenario(c, [BLOCK])
c.execute("UPDATE soc_alerts SET status = 'resolved' WHERE id = ?", (aid3,))
c.commit()
check("propose closed alert", ai_actions.propose_actions(c, vid3).get("error") == "alert_closed")

c = fresh()
ai_config.set_value(c, "mode", "advisory", "t")
aid, vid = scenario(c, [BLOCK, act("monitor")])
p = ai_actions.propose_actions(c, vid)
check("advisory mode makes no pending action", p["created"] == 0 and p["advisory"] == 1 and p["completed"] == 1, p)
check("get_action missing", ai_actions.get_action(c, 9999) is None and ai_actions.get_action(c, "x") is None)

# ------------------------------------------------------------------ approve block_ip
c = fresh()
aid, vid, p, act_id = pending(c, [BLOCK])
check("pending created", p["created"] == 1 and act_id)
h = hash_of(c, act_id)
r = ai_actions.approve(c, act_id, H, R, h, "looks right")
check("approve ok", r["ok"] is True and r["state"] == "verified", r)
a = ai_actions.get_action(c, act_id)
check("approval recorded", a["decided_by"] == H and a["decision_note"] == "looks right" and a["executed_at"])
check("result text", "blocked 203.0.113.9" in a["result"] and "verified" in a["result"], a["result"])
check("ip is blocked", ai_actions.is_ip_blocked(c, "203.0.113.9") is True)
check("other ip not blocked", ai_actions.is_ip_blocked(c, "203.0.113.10") is False)
check("block row linked to action", c.execute("SELECT action_id FROM ai_ip_blocks").fetchone()[0] == act_id)
check("alert untouched", c.execute("SELECT status FROM soc_alerts WHERE id=?", (aid,)).fetchone()[0] == "new")
events = [e["event"] for e in ai_audit.recent(c, 50)]
check("audit approved and verified", "ai_action_approved" in events and "ai_action_verified" in events)
r2 = ai_actions.approve(c, act_id, H, R, h)
check("double approve refused", r2["reason"] == "not_pending" and r2["state"] == "verified")
check("block executed once", c.execute("SELECT COUNT(*) FROM ai_ip_blocks").fetchone()[0] == 1)
rb = ai_actions.rollback(c, act_id, H, R)
check("rollback unblocks", rb["ok"] and state_of(c, act_id) == "rolled_back"
      and ai_actions.is_ip_blocked(c, "203.0.113.9") is False, rb)
check("rollback twice refused", ai_actions.rollback(c, act_id, H, R)["reason"] == "not_rollbackable")
check("rollback recorded", ai_actions.get_action(c, act_id)["rolled_back_by"] == H)

# ------------------------------------------------------------------ approve refusals
c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
h = hash_of(c, act_id)
check("viewer forbidden", ai_actions.approve(c, act_id, "eve", "viewer", h)["reason"] == "forbidden")
check("no role forbidden", ai_actions.approve(c, act_id, "eve", None, h)["reason"] == "forbidden")
check("still pending after refusals", state_of(c, act_id) == "pending_approval")
check("denial audited", any(e["event"] == "ai_action_denied" for e in ai_audit.recent(c, 20)))
check("wrong hash refused", ai_actions.approve(c, act_id, H, R, "0" * 64)["reason"] == "hash_mismatch")
check("empty hash refused", ai_actions.approve(c, act_id, H, R, "")["reason"] == "hash_mismatch")
check("unicode hash refused", ai_actions.approve(c, act_id, H, R, "\u00e9" * 64)["reason"] == "hash_mismatch")
check("bad id refused", ai_actions.approve(c, "abc", H, R, h)["reason"] == "not_found"
      and ai_actions.approve(c, 9999, H, R, h)["reason"] == "not_found")
ai_config.set_value(c, "enabled", "0", "t")
check("ai disabled refused", ai_actions.approve(c, act_id, H, R, h)["reason"] == "ai_disabled")
ai_config.set_value(c, "enabled", "1", "t")
c.execute("CREATE TABLE platform_settings (id INTEGER PRIMARY KEY, kill_switch_active INTEGER)")
c.execute("INSERT INTO platform_settings VALUES (1, 1)")
c.commit()
check("kill switch refused", ai_actions.approve(c, act_id, H, R, h)["reason"] == "kill_switch")
c.execute("UPDATE platform_settings SET kill_switch_active = 0")
c.commit()
check("role is case-insensitive", ai_actions.approve(c, act_id, H, "Senior_Defensive", h)["ok"] is True)

c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
h = hash_of(c, act_id)
c.execute("UPDATE ai_actions SET target = '8.8.8.8' WHERE id = ?", (act_id,))
c.commit()
check("tampered row detected", ai_actions.approve(c, act_id, H, R, h)["reason"] == "tamper_detected")
check("tamper executed nothing", c.execute("SELECT COUNT(*) FROM ai_ip_blocks").fetchone()[0] == 0
      and state_of(c, act_id) == "pending_approval")
check("tamper audited", any(e["event"] == "ai_action_tamper" for e in ai_audit.recent(c, 20)))

c = fresh()
aid, _, _, act_id = pending(c, [BLOCK])
h = hash_of(c, act_id)
c.execute("UPDATE soc_alerts SET status = 'resolved' WHERE id = ?", (aid,))
c.commit()
check("closed alert refused", ai_actions.approve(c, act_id, H, R, h)["reason"] == "alert_closed")

c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
h = hash_of(c, act_id)
c.execute("UPDATE ai_actions SET expires_at = '2000-01-01 00:00:00' WHERE id = ?", (act_id,))
c.commit()
r = ai_actions.approve(c, act_id, H, R, h)
check("expired approval refused", r["reason"] == "not_pending" and r["state"] == "expired", r)

# ------------------------------------------------------------------ block_ip pre-flight
for label, ip, word in (("platform host", "10.9.9.9", "platform"), ("whitelisted", "10.8.8.8", "whitelisted")):
    c = fresh()
    _, _, _, act_id = pending(c, [act("block_ip", ip)], "failed logins from %s" % ip)
    r = ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
    check("block refused: " + label, r["ok"] is False and r["state"] == "failed" and word in r["message"], r)
    check("no block row: " + label, c.execute("SELECT COUNT(*) FROM ai_ip_blocks").fetchone()[0] == 0)

c = fresh()
_, _, _, first = pending(c, [BLOCK])
ai_actions.approve(c, first, H, R, hash_of(c, first))
_, _, _, second = pending(c, [BLOCK])
r = ai_actions.approve(c, second, H, R, hash_of(c, second))
check("already blocked refused", r["state"] == "failed" and "already blocked" in r["message"], r)

c = fresh()
_, _, _, act_id = pending(c, [BLOCK])


def boom():
    raise RuntimeError("no module")


ai_actions._load_soc_response = boom
r = ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
check("safety lists unavailable fails closed", r["state"] == "failed" and "safety lists" in r["message"], r)
ai_actions._load_soc_response = lambda: FakeSR

# ------------------------------------------------------------------ suspend_account (step-up)
c = fresh()
_, _, _, act_id = pending(c, [act("suspend_account", "5", "credential stuffing victim")])
h = hash_of(c, act_id)
check("risk 3 needs step-up", ai_actions.approve(c, act_id, H, R, h)["reason"] == "step_up_required")
check("still pending", state_of(c, act_id) == "pending_approval")
r = ai_actions.approve(c, act_id, H, "admin", h, "confirmed with 2FA", step_up=True)
check("suspend ok", r["ok"] and r["state"] == "verified", r)
check("user suspended", c.execute("SELECT is_active FROM users WHERE id = 5").fetchone()[0] == 0)
check("public view hides undo", "undo_data" not in ai_actions.get_action(c, act_id)
      and ai_actions.get_action(c, act_id)["rollbackable"] is True)
check("rollback needs step-up", ai_actions.rollback(c, act_id, H, "admin")["reason"] == "step_up_required")
check("rollback viewer forbidden", ai_actions.rollback(c, act_id, H, "viewer", step_up=True)["reason"] == "forbidden")
rb = ai_actions.rollback(c, act_id, H, "admin", step_up=True)
check("rollback restores user", rb["ok"] and c.execute("SELECT is_active FROM users WHERE id = 5").fetchone()[0] == 1, rb)
check("password column untouched", c.execute("SELECT password_hash FROM users WHERE id = 5").fetchone()[0] == "hash-employee")

for label, target, word in (("admin account", "1", "administrator"), ("missing user", "77", "not found"),
                            ("non numeric", "bob", "numeric")):
    c = fresh()
    _, _, _, act_id = pending(c, [act("suspend_account", target)])
    r = ai_actions.approve(c, act_id, H, "admin", hash_of(c, act_id), step_up=True)
    check("suspend refused: " + label, r["state"] == "failed" and word in r["message"], r)
    check("no rollback after refusal: " + label,
          ai_actions.rollback(c, act_id, H, "admin", step_up=True)["reason"] == "not_rollbackable")
check("admin stays active", c.execute("SELECT is_active FROM users WHERE id = 1").fetchone()[0] == 1)

c = fresh()
_, _, _, act_id = pending(c, [act("suspend_account", "5")])
ai_actions._load_soc_response = lambda: NoopSR
r = ai_actions.approve(c, act_id, H, "admin", hash_of(c, act_id), step_up=True)
check("unchanged account is a failure", r["state"] == "failed" and "did not change" in r["message"], r)
ai_actions._load_soc_response = lambda: FakeSR

# ------------------------------------------------------------------ request_fix
c = fresh()
aid, _, _, act_id = pending(c, [act("request_fix", "", "patch the login form")])
check("risk 1 needs no step-up", ai_actions.get_action(c, act_id)["risk"] == 1)
r = ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
note = c.execute("SELECT note FROM soc_alert_notes WHERE alert_id = ?", (aid,)).fetchone()
check("request_fix verified", r["ok"] and note and "patch the login form" in note[0] and H in note[0], r)
check("request_fix rollback", ai_actions.rollback(c, act_id, H, R)["ok"]
      and c.execute("SELECT COUNT(*) FROM soc_alert_notes").fetchone()[0] == 0)

# ------------------------------------------------------------------ apply_fix
c = fresh()
c.execute("INSERT INTO remediation_log (status, target_ip) VALUES ('pending_approval', '192.168.147.129')")
c.commit()
FakeEngine.mode, FakeEngine.calls = "apply", []
_, _, _, act_id = pending(c, [act("apply_fix", "1", "CVE fix")])
h = hash_of(c, act_id)
check("apply_fix needs step-up", ai_actions.approve(c, act_id, H, "admin", h)["reason"] == "step_up_required")
r = ai_actions.approve(c, act_id, H, "admin", h, step_up=True)
check("apply_fix verified", r["ok"] and r["state"] == "verified", r)
check("engine called correctly", FakeEngine.calls == [("apply", 1, "192.168.147.129", H)], FakeEngine.calls)
check("remediation status applied", c.execute("SELECT status FROM remediation_log").fetchone()[0] == "applied")
rb = ai_actions.rollback(c, act_id, H, "admin", step_up=True)
check("apply_fix rollback", rb["ok"] and c.execute("SELECT status FROM remediation_log").fetchone()[0] == "rolled_back", rb)
check("engine rollback called", FakeEngine.calls[-1] == ("rollback", 1, "192.168.147.129", H))

c = fresh()
c.execute("INSERT INTO remediation_log (status, target_ip) VALUES ('pending_approval', '192.168.147.129')")
c.commit()
FakeEngine.mode, FakeEngine.calls = "fail", []
_, _, _, act_id = pending(c, [act("apply_fix", "1")])
r = ai_actions.approve(c, act_id, H, "admin", hash_of(c, act_id), step_up=True)
check("engine failure reported", r["state"] == "failed" and "failed" in r["message"], r)
check("failed fix has no rollback",
      ai_actions.rollback(c, act_id, H, "admin", step_up=True)["reason"] == "not_rollbackable")

c = fresh()
c.execute("INSERT INTO remediation_log (status, target_ip) VALUES ('pending_approval', '192.168.147.129')")
c.commit()
FakeEngine.mode, FakeEngine.calls = "dry", []
_, _, _, act_id = pending(c, [act("apply_fix", "1")])
r = ai_actions.approve(c, act_id, H, "admin", hash_of(c, act_id), step_up=True)
check("dry run counts as verified", r["state"] == "verified" and "dry_run" in r["message"], r)
rb = ai_actions.rollback(c, act_id, H, "admin", step_up=True)
check("dry run rollback is a no-op", rb["ok"] and all(x[0] != "rollback" for x in FakeEngine.calls), rb)

c = fresh()
c.execute("INSERT INTO remediation_log (status, target_ip) VALUES ('pending_approval', '192.168.147.129')")
c.commit()
FakeEngine.mode, FakeEngine.calls = "crash", []
_, _, _, act_id = pending(c, [act("apply_fix", "1")])
r = ai_actions.approve(c, act_id, H, "admin", hash_of(c, act_id), step_up=True)
check("engine crash contained", r["state"] == "failed" and "crashed" in r["message"], r)

c = fresh()
c.execute("INSERT INTO remediation_log (status, target_ip) VALUES ('applied', '192.168.147.129')")
c.commit()
FakeEngine.mode, FakeEngine.calls = "apply", []
for label, target, word in (("missing entry", "99", "not found"), ("not pending entry", "1", "not pending")):
    _, _, _, act_id = pending(c, [act("apply_fix", target)])
    r = ai_actions.approve(c, act_id, H, "admin", hash_of(c, act_id), step_up=True)
    check("apply_fix refused: " + label, r["state"] == "failed" and word in r["message"], r)
check("engine never called on refusal", FakeEngine.calls == [])

# ------------------------------------------------------------------ reject
c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
check("reject viewer forbidden", ai_actions.reject(c, act_id, "eve", "viewer")["reason"] == "forbidden")
r = ai_actions.reject(c, act_id, H, R, "false alarm")
check("reject ok", r["ok"] and state_of(c, act_id) == "rejected")
check("reject note stored", ai_actions.get_action(c, act_id)["decision_note"] == "false alarm")
check("approve after reject refused", ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))["reason"] == "not_pending")
check("reject twice refused", ai_actions.reject(c, act_id, H, R)["reason"] == "not_pending")
check("reject missing", ai_actions.reject(c, 9999, H, R)["reason"] == "not_found")
check("reject audited", any(e["event"] == "ai_action_rejected" for e in ai_audit.recent(c, 20)))
check("nothing executed on reject", c.execute("SELECT COUNT(*) FROM ai_ip_blocks").fetchone()[0] == 0)

# ------------------------------------------------------------------ expiry and stuck
c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
check("fresh action not expired", ai_actions.expire_stale(c) == {"expired": 0, "recovered": 0})
c.execute("UPDATE ai_actions SET expires_at = '2000-01-01 00:00:00'")
c.commit()
check("old action expired", ai_actions.expire_stale(c)["expired"] == 1 and state_of(c, act_id) == "expired")
c.execute("UPDATE ai_actions SET state = 'executing', decided_at = datetime('now')")
c.commit()
check("recent execution not recovered", ai_actions.expire_stale(c)["recovered"] == 0)
c.execute("UPDATE ai_actions SET decided_at = '2000-01-01 00:00:00'")
c.commit()
check("stuck execution recovered", ai_actions.expire_stale(c)["recovered"] == 1 and state_of(c, act_id) == "failed")
check("stuck result explains", "interrupted" in ai_actions.get_action(c, act_id)["result"])

# ------------------------------------------------------------------ executor failures
c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
original = ai_actions.EXECUTORS["block_ip"]["execute"]


def exploding(conn, row, actor):
    raise ValueError("boom")


ai_actions.EXECUTORS["block_ip"]["execute"] = exploding
r = ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
ai_actions.EXECUTORS["block_ip"]["execute"] = original
check("executor crash contained", r["state"] == "failed" and "crashed" in r["message"], r)

c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
original_verify = ai_actions.EXECUTORS["block_ip"]["verify"]
ai_actions.EXECUTORS["block_ip"]["verify"] = lambda conn, row, undo: (False, "nope")
r = ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
ai_actions.EXECUTORS["block_ip"]["verify"] = original_verify
check("unverified execution is failed", r["state"] == "failed" and "not verified" in r["message"], r)
check("unverified action can be rolled back", ai_actions.get_action(c, act_id)["rollbackable"] is True)
rb = ai_actions.rollback(c, act_id, H, R)
check("unverified rollback works", rb["ok"] and ai_actions.is_ip_blocked(c, "203.0.113.9") is False, rb)

c = fresh()
_, _, _, act_id = pending(c, [BLOCK])
ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
original_undo = ai_actions.EXECUTORS["block_ip"]["undo"]
ai_actions.EXECUTORS["block_ip"]["undo"] = lambda conn, row, undo, actor: (False, "cannot undo")
rb = ai_actions.rollback(c, act_id, H, R)
ai_actions.EXECUTORS["block_ip"]["undo"] = original_undo
check("failed rollback reported", rb["reason"] == "rollback_failed" and state_of(c, act_id) == "verified", rb)

# ------------------------------------------------------------------ no-approval actions, listing
c = fresh()
_, vid = scenario(c, [act("monitor"), act("escalate_senior", "", "unclear")])
p = ai_actions.propose_actions(c, vid)
check("safe actions need no approval", p["completed"] == 2 and p["created"] == 0, p)
check("completed cannot be approved", ai_actions.approve(
    c, p["action_ids"][0], H, R, hash_of(c, p["action_ids"][0]))["reason"] == "not_pending")
_, _, _, pend_id = pending(c, [BLOCK])
rows = ai_actions.list_actions(c)
check("list returns all", len(rows) == 3 and all("undo_data" not in x for x in rows))
check("list filter by state", [x["id"] for x in ai_actions.list_actions(c, state="pending_approval")] == [pend_id])
check("list limit", len(ai_actions.list_actions(c, limit=1)) == 1)
sm = ai_actions.summary(c)
check("summary counts", sm["pending"] == 1 and sm["counts"].get("completed") == 2 and sm["oldest_pending"], sm)

# ------------------------------------------------------------------ analyze_alert integration
c = fresh()
aid = add_alert(c)
r = ai_actions.analyze_alert(c, aid, ai_provider.MockProvider())
check("analyze_alert triages and proposes", r["status"] == "ok" and r["proposed"]["created"] == 1, r)
act_id = r["proposed"]["action_ids"][0]
ok = ai_actions.approve(c, act_id, H, R, hash_of(c, act_id))
check("end to end approve", ok["ok"] and ai_actions.is_ip_blocked(c, "203.0.113.9"), ok)
c = fresh(enabled=False)
r = ai_actions.analyze_alert(c, add_alert(c), ai_provider.MockProvider())
check("analyze_alert disabled proposes nothing", r["status"] == "skipped" and "proposed" not in r)

# ------------------------------------------------------------------ audit integrity
check("every audit chain intact", all(ai_audit.verify_chain(x)[0] for x in ALL_CONNS))

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
