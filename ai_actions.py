"""AI action workflow for the SOC (Module 10.4).

The AI only proposes. A human with an approver role approves the exact action
that was shown (bound by an HMAC hash); the platform then runs a pre-flight
check, executes, verifies, and keeps undo data so the action can be rolled back.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import threading

import ai_audit
import ai_config
import ai_schema
import ai_triage

log = logging.getLogger(__name__)

PENDING = "pending_approval"
ACTIVE_STATES = (PENDING, "executing", "verified", "completed")
STUCK_MINUTES = 10
STEP_UP_RISK = 3
_EXEC_LOCK = threading.RLock()
_SENSITIVE_COL = re.compile(r"pass|hash|secret|token|salt|totp|otp|key|recovery", re.I)
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NUM = re.compile(r"^[0-9]{1,9}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verdict_id INTEGER,
    alert_id INTEGER,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    reason TEXT,
    risk INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK(state IN ('pending_approval', 'rejected', 'expired',
        'executing', 'verified', 'failed', 'rolled_back', 'completed')),
    approval_hash TEXT NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    decided_by TEXT,
    decided_at TIMESTAMP,
    decision_note TEXT,
    executed_at TIMESTAMP,
    result TEXT,
    undo_data TEXT,
    rolled_back_by TEXT,
    rolled_back_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ai_actions_state ON ai_actions(state);
CREATE INDEX IF NOT EXISTS idx_ai_actions_alert ON ai_actions(alert_id);
CREATE TABLE IF NOT EXISTS ai_ip_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    reason TEXT,
    action_id INTEGER,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ai_ip_blocks_ip ON ai_ip_blocks(ip, active);
"""


# ------------------------------------------------------------------ basics

def ensure_schema(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def _one(conn, sql, args=()):
    cur = conn.execute(sql, args)
    row = cur.fetchone()
    if row is None:
        return None
    return dict(zip([d[0] for d in cur.description], tuple(row)))


def _secret():
    return (os.environ.get("AUTOPWN_SECRET_KEY") or "autopwn-ai-actions-default").encode("utf-8")


def compute_hash(verdict_id, alert_id, action, target, risk):
    """HMAC that binds an approval to one exact action."""
    message = json.dumps([verdict_id, alert_id, action, target, risk], separators=(",", ":"))
    return hmac.new(_secret(), message.encode("utf-8"), hashlib.sha256).hexdigest()


def row_hash(row):
    return compute_hash(row["verdict_id"], row["alert_id"], row["action"],
                        row["target"], row["risk"])


def approver_roles(conn):
    return {r for r in ai_config.get(conn, "approver_roles").split(",") if r}


def _can_decide(conn, role):
    return str(role or "").strip().lower() in approver_roles(conn)


def _fail(reason, **extra):
    out = {"ok": False, "reason": reason}
    out.update(extra)
    return out


def _coerce_id(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _public(row):
    if row is None:
        return None
    data = dict(row)
    data["rollbackable"] = bool(data.get("undo_data")) and data.get("state") in ("verified", "failed")
    data.pop("undo_data", None)
    return data


def get_action(conn, action_id):
    ensure_schema(conn)
    action_id = _coerce_id(action_id)
    if action_id is None:
        return None
    return _public(_one(conn, "SELECT * FROM ai_actions WHERE id = ?", (action_id,)))


def list_actions(conn, state=None, alert_id=None, limit=50):
    ensure_schema(conn)
    sql, args = "SELECT * FROM ai_actions WHERE 1=1", []
    if state:
        sql += " AND state = ?"
        args.append(state)
    if alert_id is not None:
        sql += " AND alert_id = ?"
        args.append(int(alert_id))
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    cur = conn.execute(sql, args)
    columns = [d[0] for d in cur.description]
    return [_public(dict(zip(columns, tuple(r)))) for r in cur.fetchall()]


def summary(conn):
    ensure_schema(conn)
    counts = {r[0]: r[1] for r in conn.execute(
        "SELECT state, COUNT(*) FROM ai_actions GROUP BY state")}
    oldest = conn.execute(
        "SELECT MIN(created_at) FROM ai_actions WHERE state = ?", (PENDING,)).fetchone()[0]
    return {"counts": counts, "pending": counts.get(PENDING, 0), "oldest_pending": oldest}


# ------------------------------------------------------------------ proposals

def _duplicate(conn, alert_id, action, target):
    row = conn.execute(
        "SELECT 1 FROM ai_actions WHERE alert_id = ? AND action = ? AND target = ? "
        "AND state IN (?, ?, ?, ?) LIMIT 1", (alert_id, action, target) + ACTIVE_STATES
    ).fetchone()
    return row is not None


def propose_actions(conn, verdict_id, actor="system"):
    """Turn a stored verdict's actions into pending or completed action rows."""
    ensure_schema(conn)
    out = {"created": 0, "completed": 0, "skipped": 0, "advisory": 0, "action_ids": []}
    verdict = _one(conn, "SELECT * FROM ai_verdicts WHERE id = ?", (_coerce_id(verdict_id),))
    if verdict is None:
        out["error"] = "verdict_not_found"
        return out
    alert = ai_triage.fetch_alert(conn, verdict["alert_id"])
    if alert is None or alert["status"] not in ai_triage.OPEN_STATUSES:
        out["error"] = "alert_closed"
        return out
    try:
        items = json.loads(verdict["actions"] or "[]")
    except ValueError:
        items = []
    ttl = ai_config.get_int(conn, "approval_ttl_hours")
    for item in items if isinstance(items, list) else []:
        name = item.get("action") if isinstance(item, dict) else None
        if name not in ai_schema.ACTIONS:
            out["skipped"] += 1
            continue
        meta = ai_schema.ACTIONS[name]
        target = str(item.get("target") or "")[:100]
        reason = str(item.get("reason") or "")[:300]
        if meta["approval"] and not item.get("executable", False):
            out["advisory"] += 1
            continue
        if _duplicate(conn, verdict["alert_id"], name, target):
            out["skipped"] += 1
            continue
        digest = compute_hash(verdict["id"], verdict["alert_id"], name, target, meta["risk"])
        if meta["approval"]:
            cur = conn.execute(
                "INSERT INTO ai_actions (verdict_id, alert_id, action, target, reason, risk, "
                "state, approval_hash, requires_approval, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now', ?))",
                (verdict["id"], verdict["alert_id"], name, target, reason, meta["risk"],
                 PENDING, digest, "+%d hours" % ttl))
            out["created"] += 1
        else:
            cur = conn.execute(
                "INSERT INTO ai_actions (verdict_id, alert_id, action, target, reason, risk, "
                "state, approval_hash, requires_approval, executed_at, result) "
                "VALUES (?, ?, ?, ?, ?, ?, 'completed', ?, 0, datetime('now'), 'recorded')",
                (verdict["id"], verdict["alert_id"], name, target, reason, meta["risk"], digest))
            out["completed"] += 1
        conn.commit()
        out["action_ids"].append(cur.lastrowid)
        ai_audit.record(conn, "ai_action_proposed", actor, {
            "action_id": cur.lastrowid, "alert_id": verdict["alert_id"],
            "action": name, "target": target})
    return out


def analyze_alert(conn, alert_id, provider=None, force=False, actor="system"):
    """Triage one alert and turn the verdict into action proposals."""
    result = ai_triage.triage_alert(conn, alert_id, provider, force, actor)
    if result["status"] == "ok":
        result["proposed"] = propose_actions(conn, result["verdict_id"], actor)
    return result


def expire_stale(conn):
    """Expire old proposals and mark interrupted executions as failed."""
    ensure_schema(conn)
    expired = conn.execute(
        "UPDATE ai_actions SET state = 'expired' WHERE state = ? AND expires_at IS NOT NULL "
        "AND expires_at <= datetime('now')", (PENDING,)).rowcount
    recovered = conn.execute(
        "UPDATE ai_actions SET state = 'failed', "
        "result = 'interrupted before finishing; check the system manually' "
        "WHERE state = 'executing' AND decided_at <= datetime('now', ?)",
        ("-%d minutes" % STUCK_MINUTES,)).rowcount
    conn.commit()
    if expired or recovered:
        ai_audit.record(conn, "ai_action_housekeeping", "system",
                        {"expired": expired, "recovered": recovered})
    return {"expired": expired, "recovered": recovered}


# ------------------------------------------------------------------ executors

def _load_soc_response():
    import soc_response
    return soc_response


def _load_remediation_engine():
    import remediation_engine
    return remediation_engine


def is_ip_blocked(conn, ip):
    """True when an active AI block exists for this address."""
    ensure_schema(conn)
    return conn.execute(
        "SELECT 1 FROM ai_ip_blocks WHERE ip = ? AND active = 1 "
        "AND (expires_at IS NULL OR expires_at > datetime('now')) LIMIT 1", (str(ip),)
    ).fetchone() is not None


def _block_pre(conn, row):
    ip = row["target"]
    if not ai_triage._ip_ok(ip):
        return False, "invalid or protected IP address"
    try:
        sr = _load_soc_response()
        if sr._is_platform_host(ip):
            return False, "the address belongs to this platform"
        if sr._is_whitelisted(ip):
            return False, "the address is whitelisted"
    except Exception:
        return False, "could not check the platform safety lists"
    if is_ip_blocked(conn, ip):
        return False, "the address is already blocked"
    return True, ""


def _block_exec(conn, row, actor):
    hours = ai_config.get_int(conn, "ip_block_hours")
    cur = conn.execute(
        "INSERT INTO ai_ip_blocks (ip, reason, action_id, expires_at) "
        "VALUES (?, ?, ?, datetime('now', ?))",
        (row["target"], (row.get("reason") or "")[:200], row["id"], "+%d hours" % hours))
    conn.commit()
    return True, "blocked %s for %d hours" % (row["target"], hours), {"block_id": cur.lastrowid}


def _block_verify(conn, row, undo):
    found = conn.execute("SELECT 1 FROM ai_ip_blocks WHERE id = ? AND active = 1",
                         (undo.get("block_id"),)).fetchone()
    return (True, "block entry is active") if found else (False, "block entry not found")


def _block_undo(conn, row, undo, actor):
    conn.execute("UPDATE ai_ip_blocks SET active = 0 WHERE id = ?", (undo.get("block_id"),))
    conn.commit()
    return True, "unblocked %s" % row["target"]


def _fix_note_pre(conn, row):
    if ai_triage.fetch_alert(conn, row["alert_id"]) is None:
        return False, "alert not found"
    return True, ""


def _fix_note_exec(conn, row, actor):
    note = "[AI action #%d approved by %s] Requested fix: %s" % (
        row["id"], str(actor)[:60], (row.get("reason") or "see the AI verdict")[:300])
    cur = conn.execute("INSERT INTO soc_alert_notes (alert_id, user_id, note) VALUES (?, NULL, ?)",
                       (row["alert_id"], note))
    conn.commit()
    return True, "note added to the alert", {"note_id": cur.lastrowid}


def _fix_note_verify(conn, row, undo):
    found = conn.execute("SELECT 1 FROM soc_alert_notes WHERE id = ?", (undo.get("note_id"),)).fetchone()
    return (True, "note present") if found else (False, "note not found")


def _fix_note_undo(conn, row, undo, actor):
    conn.execute("DELETE FROM soc_alert_notes WHERE id = ?", (undo.get("note_id"),))
    conn.commit()
    return True, "note removed"


def _user_cols(conn):
    return [r[1] for r in conn.execute("PRAGMA table_info(users)")]


def _user_snapshot(conn, user_id):
    cur = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    found = cur.fetchone()
    if found is None:
        return None
    return {d[0]: v for d, v in zip(cur.description, tuple(found))
            if not _SENSITIVE_COL.search(d[0])}


def _suspend_pre(conn, row):
    if not _NUM.match(str(row["target"])):
        return False, "target must be a numeric user id"
    snap = _user_snapshot(conn, int(row["target"]))
    if snap is None:
        return False, "user not found"
    if "admin" in str(snap.get("role", "")).lower():
        return False, "administrator accounts are never suspended by the AI workflow"
    return True, ""


def _suspend_exec(conn, row, actor):
    user_id = int(row["target"])
    before = _user_snapshot(conn, user_id)
    conn.commit()
    _load_soc_response()._pause_user(
        user_id, "AI-assisted SOC action #%d approved by %s" % (row["id"], str(actor)[:60]))
    after = _user_snapshot(conn, user_id) or {}
    restore = {k: v for k, v in before.items() if v != after.get(k)}
    if not restore:
        return False, "the account record did not change; nothing was suspended", {}
    return True, "account %d suspended" % user_id, {"user_id": user_id, "restore": restore}


def _suspend_verify(conn, row, undo):
    now = _user_snapshot(conn, undo.get("user_id")) or {}
    changed = all(now.get(k) != v for k, v in (undo.get("restore") or {}).items())
    return (True, "account record changed") if changed else (False, "account record unchanged")


def _suspend_undo(conn, row, undo, actor):
    allowed = set(_user_cols(conn))
    restore = undo.get("restore") or {}
    cols = [c for c in restore
            if isinstance(c, str) and _IDENT.match(c) and c in allowed and not _SENSITIVE_COL.search(c)]
    if not cols or len(cols) != len(restore):
        return False, "undo data is invalid; restore the account manually"
    sets = ", ".join("%s = ?" % c for c in cols)
    conn.execute("UPDATE users SET %s WHERE id = ?" % sets,
                 [restore[c] for c in cols] + [int(undo["user_id"])])
    conn.commit()
    return True, "account %s restored" % undo["user_id"]


def _log_entry(conn, log_id):
    return _one(conn, "SELECT id, status, target_ip FROM remediation_log WHERE id = ?", (log_id,))


def _apply_pre(conn, row):
    if not _NUM.match(str(row["target"])):
        return False, "target must be a remediation log id"
    entry = _log_entry(conn, int(row["target"]))
    if entry is None:
        return False, "remediation entry not found"
    if entry["status"] != "pending_approval":
        return False, "remediation entry is %s, not pending approval" % entry["status"]
    if not entry["target_ip"]:
        return False, "remediation entry has no target address"
    return True, ""


def _apply_exec(conn, row, actor):
    entry = _log_entry(conn, int(row["target"]))
    _load_remediation_engine().approve_and_apply(entry["id"], entry["target_ip"], str(actor))
    after = _log_entry(conn, entry["id"])
    status = after["status"] if after else "missing"
    if status in ("applied", "dry_run"):
        return True, "fix %s" % status, {"log_id": entry["id"],
                                         "target_ip": entry["target_ip"], "status": status}
    return False, "remediation engine reported status %s" % status, {}


def _apply_verify(conn, row, undo):
    entry = _log_entry(conn, undo.get("log_id"))
    status = entry["status"] if entry else "missing"
    return (status in ("applied", "dry_run")), "remediation status is %s" % status


def _apply_undo(conn, row, undo, actor):
    if undo.get("status") == "dry_run":
        return True, "nothing to roll back (dry run)"
    _load_remediation_engine().rollback_fix(undo["log_id"], undo["target_ip"], str(actor))
    entry = _log_entry(conn, undo["log_id"])
    status = entry["status"] if entry else "missing"
    return (status == "rolled_back"), "remediation status is %s" % status


def _always(conn, row):
    return True, ""


EXECUTORS = {
    "block_ip": {"preflight": _block_pre, "execute": _block_exec,
                 "verify": _block_verify, "undo": _block_undo},
    "request_fix": {"preflight": _fix_note_pre, "execute": _fix_note_exec,
                    "verify": _fix_note_verify, "undo": _fix_note_undo},
    "suspend_account": {"preflight": _suspend_pre, "execute": _suspend_exec,
                        "verify": _suspend_verify, "undo": _suspend_undo},
    "apply_fix": {"preflight": _apply_pre, "execute": _apply_exec,
                  "verify": _apply_verify, "undo": _apply_undo},
}


# ------------------------------------------------------------------ decisions

def _finish(conn, row, state, message, undo, actor):
    message = str(message)[:500]
    conn.execute(
        "UPDATE ai_actions SET state = ?, executed_at = datetime('now'), result = ?, "
        "undo_data = ? WHERE id = ?",
        (state, message, json.dumps(undo) if undo else None, row["id"]))
    conn.commit()
    ai_audit.record(conn, "ai_action_" + state, actor,
                    {"action_id": row["id"], "action": row["action"], "result": message})
    ok = state == "verified"
    return {"ok": ok, "reason": "" if ok else "execution_failed", "state": state,
            "message": message, "action_id": row["id"]}


def _run(conn, row, actor):
    executor = EXECUTORS.get(row["action"])
    if executor is None:
        return _finish(conn, row, "failed", "no executor for this action", None, actor)
    try:
        ok, message = executor["preflight"](conn, row)
    except Exception as exc:
        ok, message = False, "pre-flight crashed: %s" % type(exc).__name__
    if not ok:
        return _finish(conn, row, "failed", "pre-flight refused: %s" % message, None, actor)
    try:
        ok, message, undo = executor["execute"](conn, row, actor)
    except Exception as exc:
        log.warning("AI action #%s crashed", row["id"], exc_info=True)
        return _finish(conn, row, "failed", "execution crashed: %s" % type(exc).__name__, None, actor)
    if not ok:
        return _finish(conn, row, "failed", message, undo, actor)
    try:
        verified, note = executor["verify"](conn, row, undo)
    except Exception as exc:
        verified, note = False, "verification crashed: %s" % type(exc).__name__
    if not verified:
        return _finish(conn, row, "failed", "executed but not verified: %s" % note, undo, actor)
    return _finish(conn, row, "verified", "%s; verified: %s" % (message, note), undo, actor)


def approve(conn, action_id, actor, role, expected_hash, note="", step_up=False):
    """Approve exactly the action that was shown, then run it."""
    with _EXEC_LOCK:
        try:
            return _approve(conn, action_id, actor, role, expected_hash, note, step_up)
        except Exception as exc:
            log.warning("AI action approval crashed", exc_info=True)
            return _fail("internal_error", message=type(exc).__name__)


def _approve(conn, action_id, actor, role, expected_hash, note, step_up):
    ensure_schema(conn)
    action_id = _coerce_id(action_id)
    expire_stale(conn)
    row = _one(conn, "SELECT * FROM ai_actions WHERE id = ?", (action_id,)) if action_id else None
    if row is None:
        return _fail("not_found")
    if not _can_decide(conn, role):
        ai_audit.record(conn, "ai_action_denied", actor,
                        {"action_id": action_id, "role": str(role)[:30]})
        return _fail("forbidden")
    if row["state"] != PENDING:
        return _fail("not_pending", state=row["state"])
    if row["risk"] >= STEP_UP_RISK and not step_up:
        return _fail("step_up_required")
    if ai_config.get(conn, "enabled") != "1":
        return _fail("ai_disabled")
    if ai_config.kill_switch_active(conn):
        return _fail("kill_switch")
    if not hmac.compare_digest(str(expected_hash or "").encode("utf-8"),
                               row["approval_hash"].encode("utf-8")):
        return _fail("hash_mismatch")
    if row_hash(row) != row["approval_hash"]:
        ai_audit.record(conn, "ai_action_tamper", actor, {"action_id": action_id})
        return _fail("tamper_detected")
    alert = ai_triage.fetch_alert(conn, row["alert_id"])
    if alert is None or alert["status"] not in ai_triage.OPEN_STATUSES:
        return _fail("alert_closed")
    claimed = conn.execute(
        "UPDATE ai_actions SET state = 'executing', decided_by = ?, "
        "decided_at = datetime('now'), decision_note = ? "
        "WHERE id = ? AND state = ? AND approval_hash = ?",
        (str(actor)[:100], str(note or "")[:300], action_id, PENDING,
         row["approval_hash"])).rowcount
    conn.commit()
    if claimed != 1:
        return _fail("conflict")
    ai_audit.record(conn, "ai_action_approved", actor,
                    {"action_id": action_id, "action": row["action"], "target": row["target"]})
    return _run(conn, row, actor)


def reject(conn, action_id, actor, role, note=""):
    with _EXEC_LOCK:
        try:
            ensure_schema(conn)
            action_id = _coerce_id(action_id)
            expire_stale(conn)
            row = _one(conn, "SELECT * FROM ai_actions WHERE id = ?", (action_id,)) if action_id else None
            if row is None:
                return _fail("not_found")
            if not _can_decide(conn, role):
                ai_audit.record(conn, "ai_action_denied", actor,
                                {"action_id": action_id, "role": str(role)[:30]})
                return _fail("forbidden")
            changed = conn.execute(
                "UPDATE ai_actions SET state = 'rejected', decided_by = ?, "
                "decided_at = datetime('now'), decision_note = ? WHERE id = ? AND state = ?",
                (str(actor)[:100], str(note or "")[:300], action_id, PENDING)).rowcount
            conn.commit()
            if changed != 1:
                return _fail("not_pending", state=row["state"])
            ai_audit.record(conn, "ai_action_rejected", actor, {"action_id": action_id})
            return {"ok": True, "reason": "", "state": "rejected", "action_id": action_id}
        except Exception as exc:
            log.warning("AI action rejection crashed", exc_info=True)
            return _fail("internal_error", message=type(exc).__name__)


def rollback(conn, action_id, actor, role, step_up=False):
    """Undo an executed action. Allowed even when AI is off or the kill switch is on."""
    with _EXEC_LOCK:
        try:
            ensure_schema(conn)
            action_id = _coerce_id(action_id)
            row = _one(conn, "SELECT * FROM ai_actions WHERE id = ?", (action_id,)) if action_id else None
            if row is None:
                return _fail("not_found")
            if not _can_decide(conn, role):
                ai_audit.record(conn, "ai_action_denied", actor,
                                {"action_id": action_id, "role": str(role)[:30]})
                return _fail("forbidden")
            if row["state"] not in ("verified", "failed") or not row["undo_data"]:
                return _fail("not_rollbackable", state=row["state"])
            if row["risk"] >= STEP_UP_RISK and not step_up:
                return _fail("step_up_required")
            try:
                undo = json.loads(row["undo_data"])
            except ValueError:
                return _fail("not_rollbackable", state=row["state"])
            executor = EXECUTORS.get(row["action"])
            if executor is None:
                return _fail("not_rollbackable", state=row["state"])
            try:
                ok, message = executor["undo"](conn, row, undo, actor)
            except Exception as exc:
                ok, message = False, "undo crashed: %s" % type(exc).__name__
            if not ok:
                ai_audit.record(conn, "ai_action_rollback_failed", actor,
                                {"action_id": action_id, "result": str(message)[:200]})
                return _fail("rollback_failed", message=str(message)[:300])
            conn.execute(
                "UPDATE ai_actions SET state = 'rolled_back', rolled_back_by = ?, "
                "rolled_back_at = datetime('now'), result = substr(COALESCE(result, '') "
                "|| ' | rolled back: ' || ?, 1, 500) WHERE id = ?",
                (str(actor)[:100], str(message)[:150], action_id))
            conn.commit()
            ai_audit.record(conn, "ai_action_rolled_back", actor,
                            {"action_id": action_id, "result": str(message)[:200]})
            return {"ok": True, "reason": "", "state": "rolled_back",
                    "message": str(message)[:300], "action_id": action_id}
        except Exception as exc:
            log.warning("AI action rollback crashed", exc_info=True)
            return _fail("internal_error", message=type(exc).__name__)
