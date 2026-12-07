"""
ai_api.py - AI-assisted SOC endpoints (Module 10, Part e).

  GET   /api/ai/status                     AI health, action counts, audit chain state
  GET   /api/ai/actions                    proposed actions (filters: state, alert_id, limit)
  GET   /api/ai/actions/<id>               one action with the AI verdict behind it
  POST  /api/ai/actions/<id>/approve       approve and run the exact action that was shown
  POST  /api/ai/actions/<id>/reject        reject a pending action
  POST  /api/ai/actions/<id>/rollback      undo an executed action
  POST  /api/ai/analyze/<alert_id>         ask the AI to triage one alert
  GET   /api/ai/alerts/<alert_id>          AI verdict and actions for one alert
  GET   /api/ai/verdicts                   recent AI verdicts
  GET   /api/ai/audit                      recent AI audit entries and the chain check
  GET   /api/ai/config                     AI settings
  POST  /api/ai/config                     change AI settings (administrator only)

Access: Blue Team (defensive roles) and the administrator, interactive
sessions only. Only the roles in the "approver_roles" setting may decide
actions. Actions with a risk of STEP_UP_RISK or more also need the
analyst to type the account password again (and a two-factor code when
the account has two-factor enabled). Every decision is written to the AI
audit chain and to the platform audit log.

The views below are plain functions (connection, principal, data) that
return (payload, status). The Flask routes are thin wrappers, so the
logic can be tested without a login session.
"""

import logging
import sqlite3
import threading
import time

from flask import Blueprint, g, jsonify, request
from werkzeug.security import check_password_hash

import ai_actions
import ai_audit
import ai_config
import ai_db
import ai_triage
from database import get_connection
from rbac import DEFENSIVE_ROLES, admin_user_required, audit_event, user_access_required

log = logging.getLogger("autopwn")

ai_bp = Blueprint("ai_api", __name__)

ACTION_STATES = ("pending_approval", "rejected", "expired", "executing",
                 "verified", "failed", "rolled_back", "completed")
ALLOWED_APPROVERS = ("admin", "senior_defensive")
MAX_LIST = 200
MAX_NOTE = 300
STEP_UP_MAX_FAILS = 5
STEP_UP_WINDOW_SECONDS = 600

REASONS = {
    "not_found": (404, "The action was not found."),
    "forbidden": (403, "Your role may not decide AI actions."),
    "not_pending": (409, "The action is no longer waiting for a decision."),
    "step_up_required": (428, "Confirm your password to continue."),
    "step_up_failed": (403, "The confirmation was not accepted."),
    "step_up_locked": (429, "Too many failed confirmations. Try again later."),
    "ai_disabled": (409, "AI actions are switched off."),
    "kill_switch": (423, "The kill switch is on, so AI actions are paused."),
    "hash_mismatch": (409, "The action changed since you opened it. Refresh and review it again."),
    "tamper_detected": (409, "The action failed its integrity check and was not run."),
    "alert_closed": (409, "The alert is already closed."),
    "conflict": (409, "Another decision was made at the same time."),
    "not_rollbackable": (409, "This action cannot be rolled back."),
    "rollback_failed": (500, "The rollback did not complete."),
    "internal_error": (500, "The AI action failed unexpectedly."),
    "bad_request": (400, "The request is not valid."),
}
DEFAULT_FAILURE = (422, "The action could not be completed.")

_schema_ready = False
_FAILS = {}
_FAILS_LOCK = threading.Lock()


# ------------------------------------------------------------------ helpers

def _connect():
    global _schema_ready
    conn = get_connection()
    if not _schema_ready:
        try:
            ai_db.ensure_schema(conn)
            ai_actions.ensure_schema(conn)
        except Exception:
            conn.close()
            raise
        _schema_ready = True
    return conn


def _body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _bad(message):
    return {"error": message, "reason": "bad_request"}, 400


def _role(principal):
    if principal["is_admin"]:
        return "admin"
    return str(principal["role"] or "").strip().lower()


def _actor(principal):
    return str(principal["email"] or "unknown")[:100]


def _can_decide(conn, principal):
    return ai_actions._can_decide(conn, _role(principal))


def _clip_int(value, default, low, high):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _clean_note(value):
    """Returns (note, error)."""
    if value is None:
        return "", None
    if not isinstance(value, str):
        return "", "The note must be text."
    text = value.strip()
    if len(text) > MAX_NOTE:
        return "", "The note is too long (maximum %d characters)." % MAX_NOTE
    return text, None


def _outcome(res):
    """Turns an ai_actions result into (payload, http_status)."""
    if res.get("ok"):
        return dict(res), 200
    reason = res.get("reason") or "bad_request"
    status, message = REASONS.get(reason, DEFAULT_FAILURE)
    out = {"error": message, "reason": reason}
    if "state" in res:
        out["state"] = res["state"]
    if res.get("message"):
        out["detail"] = str(res["message"])[:300]
    return out, status


# ------------------------------------------------------------------ step-up

def _recent_fails(user_id):
    now = time.time()
    kept = [t for t in _FAILS.get(user_id, []) if now - t < STEP_UP_WINDOW_SECONDS]
    _FAILS[user_id] = kept
    return kept


def _locked(user_id):
    with _FAILS_LOCK:
        return len(_recent_fails(user_id)) >= STEP_UP_MAX_FAILS


def _mark_failure(user_id):
    with _FAILS_LOCK:
        _recent_fails(user_id).append(time.time())


def _clear_failures(user_id):
    with _FAILS_LOCK:
        _FAILS.pop(user_id, None)


def _two_factor_enabled(conn, user_id):
    try:
        row = conn.execute("SELECT enabled FROM two_factor WHERE user_id = ?",
                           (user_id,)).fetchone()
    except sqlite3.Error:
        return False
    return bool(row and row[0])


def verify_step_up(conn, principal, data):
    """Re-checks the person behind the session. Returns (ok, reason, needs_code)."""
    user_id = principal["user_id"]
    if _locked(user_id):
        return False, "step_up_locked", False
    needs_code = _two_factor_enabled(conn, user_id)
    password = data.get("password")
    if not isinstance(password, str) or not password:
        return False, "step_up_required", needs_code
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not check_password_hash(row[0], password):
        _mark_failure(user_id)
        return False, "step_up_failed", needs_code
    if needs_code:
        code = data.get("code")
        if not isinstance(code, str) or not code.strip():
            return False, "step_up_required", True
        accepted = False
        try:
            import two_factor
            tf_row = two_factor._row(conn, user_id)
            accepted = bool(tf_row) and bool(
                two_factor._check_totp(conn, tf_row, code)
                or two_factor._check_recovery(conn, tf_row, code))
            conn.commit()
        except Exception:
            log.warning("AI step-up two-factor check failed", exc_info=True)
            accepted = False
        if not accepted:
            _mark_failure(user_id)
            return False, "step_up_failed", True
    _clear_failures(user_id)
    return True, "", needs_code


def _step_up_refusal(reason, needs_code):
    out, status = _outcome({"ok": False, "reason": reason})
    out["needs_code"] = bool(needs_code)
    return out, status


# ------------------------------------------------------------------ views

def status_view(conn, principal):
    intact, first_bad = ai_audit.verify_chain(conn)
    return {
        "ai": ai_triage.status_summary(conn),
        "actions": ai_actions.summary(conn),
        "approver_roles": sorted(ai_actions.approver_roles(conn)),
        "can_decide": _can_decide(conn, principal),
        "audit_chain": {"intact": bool(intact), "first_bad_entry": first_bad},
    }, 200


def list_view(conn, principal, args):
    state = str(args.get("state") or "").strip()
    if state and state not in ACTION_STATES:
        return _bad("Unknown state filter.")
    alert_id = None
    raw = args.get("alert_id")
    if raw not in (None, ""):
        try:
            alert_id = int(raw)
        except (TypeError, ValueError):
            return _bad("alert_id must be a whole number.")
    limit = _clip_int(args.get("limit"), 50, 1, MAX_LIST)
    rows = ai_actions.list_actions(conn, state=state or None, alert_id=alert_id, limit=limit)
    return {"actions": rows, "can_decide": _can_decide(conn, principal)}, 200


def detail_view(conn, principal, action_id):
    row = ai_actions.get_action(conn, action_id)
    if row is None:
        return _outcome({"ok": False, "reason": "not_found"})
    verdict = None
    if row.get("alert_id") is not None:
        verdict = ai_triage.get_verdict(conn, row["alert_id"])
    return {"action": row, "verdict": verdict,
            "can_decide": _can_decide(conn, principal)}, 200


def approve_view(conn, principal, action_id, data):
    row = ai_actions.get_action(conn, action_id)
    if row is None:
        return _outcome({"ok": False, "reason": "not_found"})
    actor, role = _actor(principal), _role(principal)
    if not _can_decide(conn, principal):
        return _outcome(ai_actions.approve(conn, action_id, actor, role, "", "", False))
    expected = data.get("expected_hash")
    if not isinstance(expected, str) or not expected:
        return _bad("expected_hash is required.")
    note, error = _clean_note(data.get("note"))
    if error:
        return _bad(error)
    step_up = False
    if row["risk"] >= ai_actions.STEP_UP_RISK:
        ok, reason, needs_code = verify_step_up(conn, principal, data)
        if not ok:
            return _step_up_refusal(reason, needs_code)
        step_up = True
    return _outcome(ai_actions.approve(conn, action_id, actor, role, expected, note, step_up))


def reject_view(conn, principal, action_id, data):
    if ai_actions.get_action(conn, action_id) is None:
        return _outcome({"ok": False, "reason": "not_found"})
    note, error = _clean_note(data.get("note"))
    if error:
        return _bad(error)
    return _outcome(ai_actions.reject(conn, action_id, _actor(principal), _role(principal), note))


def rollback_view(conn, principal, action_id, data):
    row = ai_actions.get_action(conn, action_id)
    if row is None:
        return _outcome({"ok": False, "reason": "not_found"})
    actor, role = _actor(principal), _role(principal)
    step_up = False
    if _can_decide(conn, principal) and row["risk"] >= ai_actions.STEP_UP_RISK:
        ok, reason, needs_code = verify_step_up(conn, principal, data)
        if not ok:
            return _step_up_refusal(reason, needs_code)
        step_up = True
    return _outcome(ai_actions.rollback(conn, action_id, actor, role, step_up))


def analyze_view(conn, principal, alert_id, data):
    if not _can_decide(conn, principal):
        return _outcome({"ok": False, "reason": "forbidden"})
    force = data.get("force") is True
    try:
        result = ai_actions.analyze_alert(conn, alert_id, None, force, _actor(principal))
    except Exception:
        log.warning("AI analysis crashed", exc_info=True)
        return {"error": "The AI analysis failed unexpectedly.", "reason": "internal_error"}, 500
    return result, 200


def alert_view(conn, principal, alert_id):
    verdict = ai_triage.get_verdict(conn, alert_id)
    actions = ai_actions.list_actions(conn, alert_id=alert_id, limit=20)
    return {"alert_id": alert_id, "verdict": verdict, "actions": actions,
            "can_decide": _can_decide(conn, principal),
            "ai_enabled": ai_config.get(conn, "enabled") == "1"}, 200


def verdicts_view(conn, principal, args):
    limit = _clip_int(args.get("limit"), 50, 1, MAX_LIST)
    return {"verdicts": ai_triage.list_verdicts(conn, limit)}, 200


def audit_view(conn, principal, args):
    limit = _clip_int(args.get("limit"), 50, 1, MAX_LIST)
    intact, first_bad = ai_audit.verify_chain(conn)
    return {"entries": ai_audit.recent(conn, limit), "intact": bool(intact),
            "first_bad_entry": first_bad}, 200


def config_view(conn, principal):
    return {"settings": ai_config.get_all(conn),
            "allowed_approver_roles": list(ALLOWED_APPROVERS)}, 200


def _to_text(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if value is None:
        return ""
    return str(value)


def config_update(conn, principal, data):
    """Validates every key first, then saves, so a bad value changes nothing."""
    if not data:
        return _bad("Send the settings to change as a JSON object.")
    clean = {}
    for key, value in data.items():
        if key not in ai_config.SETTINGS:
            return _bad("Unknown setting: %s" % str(key)[:40])
        try:
            normalised = ai_config.SETTINGS[key][1](_to_text(value))
        except (ValueError, TypeError) as exc:
            return _bad("%s: %s" % (key, exc))
        if key == "approver_roles" and not set(normalised.split(",")) <= set(ALLOWED_APPROVERS):
            return _bad("approver_roles may only contain: %s" % ", ".join(ALLOWED_APPROVERS))
        clean[key] = normalised
    actor = _actor(principal)
    for key, value in clean.items():
        ai_config.set_value(conn, key, value, actor)
    return {"message": "Settings saved.", "changed": sorted(clean),
            "settings": ai_config.get_all(conn)}, 200


# ------------------------------------------------------------------ routes

def _serve(view, *args):
    conn = _connect()
    try:
        return view(conn, g.principal, *args)
    finally:
        conn.close()


@ai_bp.route("/api/ai/status", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_status():
    out, status = _serve(status_view)
    return jsonify(out), status


@ai_bp.route("/api/ai/actions", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_actions_list():
    out, status = _serve(list_view, request.args)
    return jsonify(out), status


@ai_bp.route("/api/ai/actions/<int:action_id>", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_action_detail(action_id):
    out, status = _serve(detail_view, action_id)
    return jsonify(out), status


@ai_bp.route("/api/ai/actions/<int:action_id>/approve", methods=["POST"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_action_approve(action_id):
    out, status = _serve(approve_view, action_id, _body())
    audit_event("ai_action_approve" if status == 200 else "ai_action_approve_refused",
                "action #%d: %s" % (action_id, out.get("reason") or "ok"))
    return jsonify(out), status


@ai_bp.route("/api/ai/actions/<int:action_id>/reject", methods=["POST"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_action_reject(action_id):
    out, status = _serve(reject_view, action_id, _body())
    audit_event("ai_action_reject" if status == 200 else "ai_action_reject_refused",
                "action #%d: %s" % (action_id, out.get("reason") or "ok"))
    return jsonify(out), status


@ai_bp.route("/api/ai/actions/<int:action_id>/rollback", methods=["POST"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_action_rollback(action_id):
    out, status = _serve(rollback_view, action_id, _body())
    audit_event("ai_action_rollback" if status == 200 else "ai_action_rollback_refused",
                "action #%d: %s" % (action_id, out.get("reason") or "ok"))
    return jsonify(out), status


@ai_bp.route("/api/ai/analyze/<int:alert_id>", methods=["POST"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_analyze(alert_id):
    out, status = _serve(analyze_view, alert_id, _body())
    audit_event("ai_analyze_requested", "alert #%d: HTTP %d" % (alert_id, status))
    return jsonify(out), status


@ai_bp.route("/api/ai/alerts/<int:alert_id>", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_alert(alert_id):
    out, status = _serve(alert_view, alert_id)
    return jsonify(out), status


@ai_bp.route("/api/ai/verdicts", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_verdicts():
    out, status = _serve(verdicts_view, request.args)
    return jsonify(out), status


@ai_bp.route("/api/ai/audit", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_audit_log():
    out, status = _serve(audit_view, request.args)
    return jsonify(out), status


@ai_bp.route("/api/ai/config", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_config_get():
    out, status = _serve(config_view)
    return jsonify(out), status


@ai_bp.route("/api/ai/config", methods=["POST"])
@admin_user_required
def ai_config_set():
    out, status = _serve(config_update, _body())
    audit_event("ai_config_changed" if status == 200 else "ai_config_refused",
                ", ".join(out.get("changed", [])) or out.get("reason", "none"))
    return jsonify(out), status
