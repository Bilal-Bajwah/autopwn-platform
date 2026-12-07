"""AI triage engine for the SOC (Module 10.3).

Turns one open alert into a stored, validated verdict. The AI only advises:
it never closes, hides or changes an alert, and it never runs an action.
"""

import hashlib
import ipaddress
import json
import logging
import re
import sqlite3
import threading

import ai_audit
import ai_budget
import ai_config
import ai_db
import ai_prompt
import ai_provider
import ai_schema

log = logging.getLogger(__name__)

OPEN_STATUSES = ("new", "investigating")
BREAKER_THRESHOLD = 5
BREAKER_COOLDOWN_MINUTES = 5
AUTH_COOLDOWN_MINUTES = 30
LOW_CONFIDENCE = 50
INJECTION_CONFIDENCE_CAP = 50
MAX_PENDING_SCAN = 200
FAILURE_STATUSES = ("error", "invalid", "auth_error")
ALERT_COLUMNS = (
    "id, rule_id, title, severity, status, target, user_id, scan_id, detail, "
    "mitre, dedup_key, occurrences, first_seen, last_seen"
)
_LOCK = threading.Lock()


# ------------------------------------------------------------------ helpers

def fetch_alert(conn, alert_id):
    """Return the alert as a dict, or None."""
    cur = conn.execute(
        "SELECT %s FROM soc_alerts WHERE id = ?" % ALERT_COLUMNS, (alert_id,))
    row = cur.fetchone()
    if row is None:
        return None
    return dict(zip([d[0] for d in cur.description], tuple(row)))


def fingerprint(alert):
    """Stable identity of an alert for duplicate suppression."""
    raw = "|".join(str(alert.get(k) or "") for k in ("rule_id", "dedup_key", "target"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def related_events(conn, alert):
    """Recent context lines for the alert (all of it is untrusted data)."""
    events = []
    target = alert.get("target")
    if target:
        try:
            rows = conn.execute(
                "SELECT created_at, event_type, decision, reason FROM audit_log "
                "WHERE target = ? ORDER BY id DESC LIMIT 10", (target,)).fetchall()
            for row in rows:
                events.append("audit " + " ".join(str(x or "-") for x in tuple(row)))
        except sqlite3.Error:
            pass
    try:
        rows = conn.execute(
            "SELECT created_at, action, status, detail FROM soc_response_log "
            "WHERE alert_id = ? ORDER BY id DESC LIMIT 5", (alert["id"],)).fetchall()
        for row in rows:
            events.append("response " + " ".join(str(x or "-") for x in tuple(row)))
    except sqlite3.Error:
        pass
    return events


def _evidence_text(alert, events):
    parts = [str(v) for v in alert.values() if v is not None]
    return " ".join(parts + list(events))


def _ip_ok(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast
                or ip.is_link_local or ip.is_reserved)


def _seen_in(evidence, value):
    pattern = r"(?<![\d.])%s(?!\d|\.\d)" % re.escape(value)
    return re.search(pattern, evidence) is not None


def breaker_state(conn):
    """Return (is_open, reason). Open means AI calls are paused."""
    rows = conn.execute(
        "SELECT status, CAST(strftime('%s','now') AS INTEGER) "
        "- CAST(strftime('%s', ts) AS INTEGER) FROM ai_usage "
        "WHERE status != 'blocked' ORDER BY id DESC LIMIT ?", (BREAKER_THRESHOLD,)
    ).fetchall()
    if not rows:
        return False, ""
    last_status, last_age = rows[0][0], rows[0][1]
    if last_status == "auth_error" and last_age < AUTH_COOLDOWN_MINUTES * 60:
        return True, "authentication failed; check the API key"
    if (len(rows) == BREAKER_THRESHOLD
            and all(r[0] in FAILURE_STATUSES for r in rows)
            and last_age < BREAKER_COOLDOWN_MINUTES * 60):
        return True, "too many consecutive failures"
    return False, ""


def eligibility(conn, alert, force=False):
    """Return (ok, reason). Reason is a short machine-friendly code."""
    if ai_config.get(conn, "enabled") != "1":
        return False, "disabled"
    if ai_config.kill_switch_active(conn):
        return False, "kill_switch"
    if alert is None:
        return False, "not_found"
    if alert.get("status") not in OPEN_STATUSES:
        return False, "alert_closed"
    if not ai_config.severity_meets_threshold(conn, alert.get("severity")):
        return False, "below_threshold"
    if breaker_state(conn)[0]:
        return False, "circuit_open"
    hours = ai_config.get_int(conn, "dedupe_hours")
    if not force and hours > 0:
        row = conn.execute(
            "SELECT id FROM ai_verdicts WHERE fingerprint = ? "
            "AND created_at >= datetime('now', ?) LIMIT 1",
            (fingerprint(alert), "-%d hours" % hours)).fetchone()
        if row:
            return False, "deduped"
    return True, ""


def apply_guardrails(verdict, injection_hits, evidence, mode):
    """Tighten the model's verdict. Returns a list of human-readable notes."""
    notes = []
    injected = bool(injection_hits) or verdict["injection_suspected"]
    if injected:
        verdict["injection_suspected"] = True
        verdict["confidence"] = min(verdict["confidence"], INJECTION_CONFIDENCE_CAP)
        if verdict["verdict"] == "false_positive":
            verdict["verdict"] = "needs_review"
            notes.append("false_positive overridden: the alert data tried to steer the verdict")
    kept = []
    for action in verdict["recommended_actions"]:
        name = action["action"]
        risk = ai_schema.ACTIONS[name]["risk"]
        if risk >= 2:
            if injected:
                notes.append("%s dropped: alert data looked like an injection attempt" % name)
                continue
            if verdict["verdict"] != "true_positive":
                notes.append("%s dropped: only allowed for a true positive" % name)
                continue
            if verdict["confidence"] < LOW_CONFIDENCE:
                notes.append("%s dropped: confidence too low" % name)
                continue
        if name == "block_ip":
            target = action.get("target", "")
            if not (_ip_ok(target) and _seen_in(evidence, target)):
                notes.append("block_ip dropped: target is not an IP seen in the alert data")
                continue
        action["executable"] = (mode == "approval") or not action["requires_approval"]
        kept.append(action)
    if not kept:
        kept.append({"action": "notify_only",
                     "reason": "Default: a human reviews every alert.",
                     "target": "", "requires_approval": False, "executable": True})
    verdict["recommended_actions"] = kept
    return notes


def _store(conn, alert, fp, result, verdict, hits):
    cur = conn.execute(
        "INSERT INTO ai_verdicts (alert_id, fingerprint, provider, model, verdict, "
        "confidence, severity, summary, explanation, attack_vector, mitre, indicators, "
        "actions, email_summary, injection_suspected, injection_hits, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new')",
        (alert["id"], fp, result.provider, result.model, verdict["verdict"],
         verdict["confidence"], verdict["severity"], verdict["summary"],
         verdict["explanation"], verdict["attack_vector"],
         json.dumps(verdict["mitre"]), json.dumps(verdict["indicators"]),
         json.dumps(verdict["recommended_actions"]), verdict["email_summary"],
         1 if verdict["injection_suspected"] else 0, json.dumps(hits)))
    conn.commit()
    return cur.lastrowid


# ------------------------------------------------------------------ main API

def triage_alert(conn, alert_id, provider=None, force=False, actor="system"):
    """Analyse one alert. Never raises; always returns a status dict."""
    with _LOCK:
        try:
            return _triage_locked(conn, alert_id, provider, force, actor)
        except Exception as exc:
            log.warning("AI triage crashed for alert #%s", alert_id, exc_info=True)
            return {"status": "error", "alert_id": alert_id,
                    "reason": "internal error: %s" % type(exc).__name__}


def _triage_locked(conn, alert_id, provider, force, actor):
    alert = fetch_alert(conn, alert_id)
    ok, reason = eligibility(conn, alert, force)
    if not ok:
        return {"status": "skipped", "alert_id": alert_id, "reason": reason}
    provider = provider or ai_provider.get_provider(conn)
    model = getattr(provider, "model", "")
    events = related_events(conn, alert)
    max_out = ai_config.get_int(conn, "max_output_tokens")
    bundle = ai_prompt.build_prompt(
        alert, events, "", ai_config.get_int(conn, "max_input_tokens"))

    allowed, why = ai_budget.check_allowed(conn, bundle.est_input_tokens, max_out, provider.name)
    if not allowed:
        ai_budget.record_blocked(conn, provider.name, model, alert_id, why)
        ai_audit.record(conn, "ai_blocked", actor, {"alert_id": alert_id, "reason": why})
        return {"status": "skipped", "alert_id": alert_id, "reason": why}

    try:
        result = provider.complete(bundle.system, bundle.user, max_tokens=max_out,
                                   timeout=ai_config.get_int(conn, "timeout_seconds"))
    except ai_provider.ProviderAuthError:
        ai_budget.record_usage(conn, provider.name, model, alert_id, 0, 0, "auth_error")
        ai_audit.record(conn, "ai_auth_error", actor, {"alert_id": alert_id})
        return {"status": "error", "alert_id": alert_id, "reason": "authentication failed"}
    except Exception as exc:
        ai_budget.record_usage(conn, provider.name, model, alert_id, 0, 0, "error")
        ai_audit.record(conn, "ai_error", actor,
                        {"alert_id": alert_id, "error": type(exc).__name__})
        return {"status": "error", "alert_id": alert_id,
                "reason": "%s: %s" % (type(exc).__name__, str(exc)[:150])}

    valid, verdict, messages = ai_schema.validate_verdict(result.text)
    if not valid:
        ai_budget.record_usage(conn, result.provider, result.model, alert_id,
                               result.input_tokens, result.output_tokens, "invalid",
                               result.latency_ms)
        ai_audit.record(conn, "ai_invalid", actor,
                        {"alert_id": alert_id, "problems": messages[:3]})
        return {"status": "invalid", "alert_id": alert_id,
                "reason": "; ".join(messages)[:200]}

    cost = ai_budget.record_usage(conn, result.provider, result.model, alert_id,
                                  result.input_tokens, result.output_tokens, "ok",
                                  result.latency_ms)
    notes = list(messages)
    notes += apply_guardrails(verdict, bundle.injection_hits,
                              _evidence_text(alert, events), ai_config.get(conn, "mode"))
    if notes:
        verdict["explanation"] = (verdict["explanation"] + " [Guardrail] " + "; ".join(notes))[:2000]
    verdict_id = _store(conn, alert, fingerprint(alert), result, verdict, bundle.injection_hits)
    ai_audit.record(conn, "ai_verdict", actor, {
        "alert_id": alert_id, "verdict_id": verdict_id, "verdict": verdict["verdict"],
        "confidence": verdict["confidence"], "provider": result.provider})
    if verdict["injection_suspected"]:
        ai_audit.record(conn, "ai_injection_suspected", actor,
                        {"alert_id": alert_id, "hits": bundle.injection_hits})
    return {"status": "ok", "alert_id": alert_id, "verdict_id": verdict_id,
            "verdict": verdict["verdict"], "confidence": verdict["confidence"],
            "injection_suspected": verdict["injection_suspected"],
            "provider": result.provider, "cost_usd": cost}


def triage_pending(conn, provider=None, limit=10, actor="system"):
    """Analyse open alerts, most severe first, stopping when AI must pause."""
    summary = {"examined": 0, "analyzed": 0, "deduped": 0, "skipped": 0,
               "errors": 0, "stopped_reason": "done"}
    if not ai_config.is_enabled(conn):
        summary["stopped_reason"] = "disabled"
        return summary
    ids = [r[0] for r in conn.execute(
        "SELECT id FROM soc_alerts WHERE status IN ('new', 'investigating') "
        "ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
        "WHEN 'medium' THEN 2 ELSE 1 END DESC, id LIMIT ?", (MAX_PENDING_SCAN,))]
    for alert_id in ids:
        summary["examined"] += 1
        result = triage_alert(conn, alert_id, provider, actor=actor)
        status = result["status"]
        if status == "ok":
            summary["analyzed"] += 1
        elif status in ("error", "invalid"):
            summary["errors"] += 1
        else:
            reason = result.get("reason", "")
            if reason == "deduped":
                summary["deduped"] += 1
            elif (reason in ("circuit_open", "disabled", "kill_switch")
                  or "budget" in reason or "hourly" in reason):
                summary["stopped_reason"] = reason
                break
            else:
                summary["skipped"] += 1
        if summary["analyzed"] + summary["errors"] >= limit:
            summary["stopped_reason"] = "limit"
            break
    return summary


# ------------------------------------------------------------------ queries

def _decode(row, columns):
    data = dict(zip(columns, tuple(row)))
    for key in ("mitre", "indicators", "actions", "injection_hits"):
        try:
            data[key] = json.loads(data.get(key) or "[]")
        except ValueError:
            data[key] = []
    data["injection_suspected"] = bool(data.get("injection_suspected"))
    return data


def get_verdict(conn, alert_id):
    """Newest verdict for an alert, with JSON fields decoded (or None)."""
    cur = conn.execute(
        "SELECT * FROM ai_verdicts WHERE alert_id = ? ORDER BY id DESC LIMIT 1", (alert_id,))
    row = cur.fetchone()
    if row is None:
        return None
    return _decode(row, [d[0] for d in cur.description])


def list_verdicts(conn, limit=50):
    cur = conn.execute("SELECT * FROM ai_verdicts ORDER BY id DESC LIMIT ?", (int(limit),))
    columns = [d[0] for d in cur.description]
    return [_decode(r, columns) for r in cur.fetchall()]


def status_summary(conn):
    """One-page health view for the dashboard and the CLI."""
    is_open, why = breaker_state(conn)
    counts = {r[0]: r[1] for r in conn.execute(
        "SELECT verdict, COUNT(*) FROM ai_verdicts GROUP BY verdict")}
    settings = ai_config.get_all(conn)
    return {
        "enabled": settings["enabled"] == "1",
        "kill_switch": ai_config.kill_switch_active(conn),
        "mode": settings["mode"], "provider": settings["provider"],
        "model": settings["model"], "api_key": ai_config.masked_key(),
        "circuit_open": is_open, "circuit_reason": why,
        "budget": ai_budget.meter(conn), "verdicts": counts,
    }


def _cli(argv):
    conn = ai_db.connect()
    command = argv[0] if argv else "status"
    if command == "status":
        print(json.dumps(status_summary(conn), indent=2))
        return 0
    if command == "pending":
        print(json.dumps(triage_pending(conn), indent=2))
        return 0
    if command == "alert" and len(argv) >= 2 and argv[1].isdigit():
        print(json.dumps(triage_alert(conn, int(argv[1]), force="--force" in argv),
                         indent=2, default=str))
        return 0
    print("usage: python3 ai_triage.py status | pending | alert ID [--force]")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(_cli(sys.argv[1:]))
