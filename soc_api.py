"""
soc_api.py - SOC alert workflow endpoints (Module 6, Part 2).

  GET   /api/soc/alerts               list alerts (filters: status, severity, limit)
  GET   /api/soc/alerts/<id>          one alert with its notes
  PATCH /api/soc/alerts/<id>          change status, add a note, assign
  POST  /api/soc/alerts/<id>/notes    add a note
  GET   /api/soc/summary              counts for the dashboard cards
  GET   /api/soc/baselines            approved asset baselines
  POST  /api/soc/baseline             accept a completed scan as the new baseline
  POST  /api/soc/detect               run the account-signal detection now
  GET   /api/soc/response             response mode, playbooks and recent automatic actions
  POST  /api/soc/response/mode        switch between monitor and active mode (administrator only)

Access: Blue Team (defensive roles) and the administrator, interactive
sessions only (API keys are not accepted). The Red Team has no access.
Junior analysts may only take a new alert (new -> investigating) and add
notes. Senior defensive analysts and the administrator decide everything
else: closing, reopening, assignment, baselines and manual detection runs.
Every change is written to the audit log.
"""

import json
import sqlite3

from flask import Blueprint, g, jsonify, request

import soc_engine
import soc_response
import soc_scheduler
from database import get_connection
from rbac import DEFENSIVE_ROLES, admin_user_required, audit_event, user_access_required

soc_bp = Blueprint("soc_api", __name__)

STATUSES = ("new", "investigating", "resolved", "false_positive")
OPEN_STATUSES = ("new", "investigating")
CLOSING_STATUSES = ("resolved", "false_positive")
SEVERITIES = ("low", "medium", "high", "critical")
TRANSITIONS = {
    "new": ("investigating", "resolved", "false_positive"),
    "investigating": ("new", "resolved", "false_positive"),
    "resolved": ("investigating",),
    "false_positive": ("investigating",),
}
MIN_NOTE_CHARS = 5
MAX_NOTE_CHARS = 1000
MAX_WINDOW_MINUTES = 1440

ALERT_COLUMNS = (
    "a.id, a.rule_id, a.title, a.severity, a.status, a.target, a.user_id, a.scan_id, "
    "a.detail, a.mitre, a.occurrences, a.assigned_to, a.first_seen, a.last_seen, "
    "a.resolved_at, u.full_name AS assigned_name"
)
SEVERITY_ORDER = "CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"

NOTES_SCHEMA = """
CREATE TABLE IF NOT EXISTS soc_alert_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    user_id INTEGER,
    note TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES soc_alerts(id)
);
CREATE INDEX IF NOT EXISTS idx_soc_alert_notes_alert ON soc_alert_notes(alert_id);
"""

_schema_ready = False


def _connect():
    global _schema_ready
    conn = get_connection()
    if not _schema_ready:
        try:
            soc_engine.ensure_schema(conn)
            conn.executescript(NOTES_SCHEMA)
        except Exception:
            conn.close()
            raise
        _schema_ready = True
    return conn


def _bad(message, code=400):
    return jsonify({"error": message}), code


def _is_senior():
    principal = g.principal
    return bool(principal["is_admin"]) or principal["role"] == "senior_defensive"


def _json_object():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _is_whole_number(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _clean_note(value):
    """Returns (note, error). note is None when no note was supplied."""
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, "The note must be text"
    text = value.strip()
    if not text:
        return None, None
    if len(text) < MIN_NOTE_CHARS:
        return None, "The note must have at least %d characters" % MIN_NOTE_CHARS
    if len(text) > MAX_NOTE_CHARS:
        return None, "The note is too long (maximum %d characters)" % MAX_NOTE_CHARS
    return text, None


def _fetch_alert(conn, alert_id):
    row = conn.execute(
        "SELECT " + ALERT_COLUMNS + " FROM soc_alerts a "
        "LEFT JOIN users u ON u.id = a.assigned_to WHERE a.id = ?",
        (alert_id,),
    ).fetchone()
    return dict(row) if row else None


@soc_bp.route("/api/soc/alerts", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def list_alerts():
    status = (request.args.get("status") or "").strip()
    severity = (request.args.get("severity") or "").strip()
    limit = max(1, min(request.args.get("limit", default=200, type=int), 500))

    if status and status != "open" and status not in STATUSES:
        return _bad("Unknown status filter")
    if severity and severity not in SEVERITIES:
        return _bad("Unknown severity filter")

    clauses, params = [], []
    if status == "open":
        clauses.append("a.status IN ('new', 'investigating')")
    elif status:
        clauses.append("a.status = ?")
        params.append(status)
    if severity:
        clauses.append("a.severity = ?")
        params.append(severity)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT " + ALERT_COLUMNS + " FROM soc_alerts a "
            "LEFT JOIN users u ON u.id = a.assigned_to " + where +
            " ORDER BY " + SEVERITY_ORDER + " DESC, a.last_seen DESC, a.id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
    finally:
        conn.close()
    return jsonify([dict(row) for row in rows]), 200


@soc_bp.route("/api/soc/summary", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def summary():
    conn = _connect()
    try:
        open_rows = conn.execute(
            "SELECT severity, COUNT(*) AS n FROM soc_alerts "
            "WHERE status IN ('new', 'investigating') GROUP BY severity"
        ).fetchall()
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS n FROM soc_alerts GROUP BY status"
        ).fetchall()
        recent = conn.execute(
            "SELECT COUNT(*) AS n FROM soc_alerts WHERE first_seen >= datetime('now', '-24 hours')"
        ).fetchone()["n"]
        baselines = conn.execute("SELECT COUNT(*) AS n FROM asset_baseline").fetchone()["n"]
    finally:
        conn.close()

    open_by_severity = {name: 0 for name in SEVERITIES}
    for row in open_rows:
        open_by_severity[row["severity"]] = row["n"]
    by_status = {name: 0 for name in STATUSES}
    for row in status_rows:
        by_status[row["status"]] = row["n"]
    return jsonify({
        "open_by_severity": open_by_severity,
        "open_total": sum(open_by_severity.values()),
        "by_status": by_status,
        "new_last_24h": recent,
        "baselines": baselines,
    }), 200


@soc_bp.route("/api/soc/alerts/<int:alert_id>", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def alert_detail(alert_id):
    conn = _connect()
    try:
        alert = _fetch_alert(conn, alert_id)
        if alert is None:
            return _bad("Alert #%d not found" % alert_id, 404)
        notes = conn.execute(
            "SELECT n.id, n.user_id, n.note, n.created_at, u.full_name, u.email "
            "FROM soc_alert_notes n LEFT JOIN users u ON u.id = n.user_id "
            "WHERE n.alert_id = ? ORDER BY n.id",
            (alert_id,),
        ).fetchall()
    finally:
        conn.close()
    alert["notes"] = [dict(row) for row in notes]
    return jsonify(alert), 200


@soc_bp.route("/api/soc/alerts/<int:alert_id>", methods=["PATCH"])
@user_access_required(*DEFENSIVE_ROLES)
def update_alert(alert_id):
    data = _json_object()
    if not data:
        return _bad("A JSON object with status, note and/or assigned_to is required")
    if set(data) - {"status", "note", "assigned_to"}:
        return _bad("Only status, note and assigned_to can be changed")

    senior = _is_senior()
    actor_id = g.principal["user_id"]
    note, error = _clean_note(data.get("note"))
    if error:
        return _bad(error)

    conn = _connect()
    try:
        alert = conn.execute(
            "SELECT id, status, assigned_to FROM soc_alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if alert is None:
            return _bad("Alert #%d not found" % alert_id, 404)

        old_status = alert["status"]
        old_assignee = alert["assigned_to"]
        new_status = data.get("status", old_status)
        if new_status not in STATUSES:
            return _bad("Unknown status")

        status_changed = new_status != old_status
        if status_changed:
            if new_status not in TRANSITIONS[old_status]:
                return _bad("An alert cannot move from %s to %s" % (old_status, new_status))
            if not senior and not (old_status == "new" and new_status == "investigating"):
                return _bad("Only a senior defensive analyst or the administrator can make this change", 403)
            if new_status in CLOSING_STATUSES and note is None:
                return _bad("A note of at least %d characters is required to close an alert" % MIN_NOTE_CHARS)

        new_assignee = old_assignee
        if "assigned_to" in data:
            if not senior:
                return _bad("Only a senior defensive analyst or the administrator can assign alerts", 403)
            value = data["assigned_to"]
            if value is None:
                new_assignee = None
            elif _is_whole_number(value):
                target = conn.execute(
                    "SELECT id, role, account_status FROM users WHERE id = ?", (value,)
                ).fetchone()
                valid = (
                    target is not None
                    and target["account_status"] == "active"
                    and (target["role"] in DEFENSIVE_ROLES or target["role"] == "admin")
                )
                if not valid:
                    return _bad("The assignee must be an active defensive analyst or the administrator")
                new_assignee = value
            else:
                return _bad("assigned_to must be a user id or null")
        assign_changed = new_assignee != old_assignee

        if not status_changed and not assign_changed and note is None:
            return _bad("Nothing to change")
        if status_changed and new_status == "investigating" and new_assignee is None:
            new_assignee = actor_id
            assign_changed = True

        if status_changed:
            closing = 1 if new_status in CLOSING_STATUSES else 0
            conn.execute(
                "UPDATE soc_alerts SET status = ?, assigned_to = ?, "
                "resolved_at = CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END WHERE id = ?",
                (new_status, new_assignee, closing, alert_id),
            )
        elif assign_changed:
            conn.execute("UPDATE soc_alerts SET assigned_to = ? WHERE id = ?", (new_assignee, alert_id))
        if note is not None:
            conn.execute(
                "INSERT INTO soc_alert_notes (alert_id, user_id, note) VALUES (?, ?, ?)",
                (alert_id, actor_id, note),
            )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        return _bad("Another open alert with the same key already exists. Resolve that one first.", 409)
    finally:
        conn.close()

    audit_event(
        "soc_alert_updated",
        "alert #%d: status %s -> %s; assignee %s -> %s; note %s"
        % (alert_id, old_status, new_status, old_assignee, new_assignee, "added" if note else "none"),
    )
    conn = _connect()
    try:
        fresh = _fetch_alert(conn, alert_id)
    finally:
        conn.close()
    return jsonify({"message": "Alert updated.", "alert": fresh}), 200


@soc_bp.route("/api/soc/alerts/<int:alert_id>/notes", methods=["POST"])
@user_access_required(*DEFENSIVE_ROLES)
def add_note(alert_id):
    data = _json_object()
    if data is None:
        return _bad("A JSON object with a note is required")
    note, error = _clean_note(data.get("note"))
    if error:
        return _bad(error)
    if note is None:
        return _bad("A note of at least %d characters is required" % MIN_NOTE_CHARS)

    conn = _connect()
    try:
        if conn.execute("SELECT 1 FROM soc_alerts WHERE id = ?", (alert_id,)).fetchone() is None:
            return _bad("Alert #%d not found" % alert_id, 404)
        conn.execute(
            "INSERT INTO soc_alert_notes (alert_id, user_id, note) VALUES (?, ?, ?)",
            (alert_id, g.principal["user_id"], note),
        )
        conn.commit()
    finally:
        conn.close()
    audit_event("soc_alert_note_added", "alert #%d" % alert_id)
    return jsonify({"message": "Note added."}), 201


@soc_bp.route("/api/soc/baselines", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def list_baselines():
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT target_ip, scan_id, snapshot, set_by, created_at FROM asset_baseline "
            "ORDER BY target_ip"
        ).fetchall()
    finally:
        conn.close()
    result = []
    for row in rows:
        try:
            snapshot = json.loads(row["snapshot"])
        except (TypeError, ValueError):
            snapshot = {}
        result.append({
            "target_ip": row["target_ip"],
            "scan_id": row["scan_id"],
            "set_by": row["set_by"],
            "created_at": row["created_at"],
            "ports": len(snapshot.get("ports", {})),
            "cves": len(snapshot.get("cves", {})),
        })
    return jsonify(result), 200


@soc_bp.route("/api/soc/baseline", methods=["POST"])
@user_access_required("senior_defensive")
def accept_baseline():
    data = _json_object()
    scan_id = data.get("scan_id") if data else None
    if not _is_whole_number(scan_id):
        return _bad("scan_id (a whole number) is required")

    conn = _connect()
    try:
        scan = conn.execute(
            "SELECT id, target_ip, status FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if scan is None:
            return _bad("Scan #%d not found" % scan_id, 404)
        if scan["status"] != "completed":
            return _bad("Only a completed scan can become the baseline")
        soc_engine.set_baseline(conn, scan["target_ip"], scan_id, g.principal["email"] or "unknown")
        target_ip = scan["target_ip"]
    finally:
        conn.close()
    audit_event("soc_baseline_set", "baseline of %s set from scan #%d" % (target_ip, scan_id))
    return jsonify({"message": "Baseline updated.", "target_ip": target_ip, "scan_id": scan_id}), 200


@soc_bp.route("/api/soc/detect", methods=["POST"])
@user_access_required("senior_defensive")
def run_detection_now():
    data = request.get_json(silent=True)
    minutes = soc_engine.DEFAULT_WINDOW_MINUTES
    if isinstance(data, dict) and "window_minutes" in data:
        value = data["window_minutes"]
        if not _is_whole_number(value) or not 1 <= value <= MAX_WINDOW_MINUTES:
            return _bad("window_minutes must be a whole number between 1 and %d" % MAX_WINDOW_MINUTES)
        minutes = value

    conn = _connect()
    try:
        result = soc_engine.run_detection(conn, minutes)
        responses = soc_engine.sweep_responses(conn)
        if responses is not None:
            result["responses"] = responses
    finally:
        conn.close()
    audit_event(
        "soc_detection_run",
        "window %d min: %d new, %d updated" % (minutes, result["new_alerts"], result["updated_alerts"]),
    )
    return jsonify(result), 200


def _scheduler_status(conn):
    """Heartbeat of the background monitor, or None when it cannot be read."""
    try:
        return soc_scheduler.get_status(conn)
    except Exception:
        return None


@soc_bp.route("/api/soc/response", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def response_overview():
    conn = _connect()
    try:
        soc_response.ensure_schema(conn)
        data = {
            "mode": soc_response.get_mode(conn),
            "playbooks": soc_response.describe_playbooks(),
            "actions": soc_response.recent_actions(conn, 50),
            "scheduler": _scheduler_status(conn),
        }
    finally:
        conn.close()
    return jsonify(data), 200


@soc_bp.route("/api/soc/response/mode", methods=["POST"])
@admin_user_required
def set_response_mode():
    data = _json_object()
    mode = data.get("mode") if data else None
    if mode not in soc_response.MODES:
        return _bad("mode must be 'monitor' or 'active'")
    conn = _connect()
    try:
        old_mode = soc_response.get_mode(conn)
        soc_response.set_mode(conn, mode, g.principal["email"] or "unknown")
    finally:
        conn.close()
    audit_event("soc_response_mode_changed", "mode %s -> %s" % (old_mode, mode))
    return jsonify({"message": "Response mode is now %s." % mode, "mode": mode}), 200


# ---------------------------------------------------------------------------
# Part 6: SOC reports (statistics for the dashboard and a CSV export)
# ---------------------------------------------------------------------------
import csv
import io
from datetime import datetime, timedelta, timezone

from flask import Response

REPORT_PERIODS = (7, 30, 90)
DEFAULT_REPORT_DAYS = 30
MAX_CSV_ROWS = 5000
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
RESPONSE_RESULTS = ("executed", "simulated", "blocked", "failed")
PERIOD_START = "datetime('now', 'start of day', ?)"
CSV_COLUMNS = ("Alert ID", "First seen (UTC)", "Last seen (UTC)", "Severity", "Status", "Rule", "Title",
               "Target", "Occurrences", "Assigned to", "Resolved at (UTC)", "MITRE technique")
CSV_KEYS = ("id", "first_seen", "last_seen", "severity", "status", "rule_id", "title",
            "target", "occurrences", "assigned_name", "resolved_at", "mitre")


def _report_days():
    """Returns (days, error). Only the periods in REPORT_PERIODS are accepted."""
    raw = request.args.get("days")
    if raw is None or raw == "":
        return DEFAULT_REPORT_DAYS, None
    try:
        days = int(raw)
    except (TypeError, ValueError):
        return None, "days must be a whole number"
    if days not in REPORT_PERIODS:
        return None, "days must be one of: " + ", ".join(str(item) for item in REPORT_PERIODS)
    return days, None


def _period_offset(days):
    """The period is today plus the previous days-1 whole calendar days (UTC)."""
    return "-%d days" % (days - 1)


def _build_report(conn, days):
    window = _period_offset(days)
    where = "FROM soc_alerts WHERE first_seen >= " + PERIOD_START

    totals = conn.execute(
        "SELECT COUNT(*) AS alerts, "
        "COALESCE(SUM(CASE WHEN status IN ('new', 'investigating') THEN 1 ELSE 0 END), 0) AS open_alerts "
        + where, (window,)).fetchone()

    by_severity = {name: 0 for name in SEVERITIES}
    for row in conn.execute("SELECT severity, COUNT(*) AS n " + where + " GROUP BY severity", (window,)):
        by_severity[row["severity"]] = row["n"]

    by_status = {name: 0 for name in STATUSES}
    for row in conn.execute("SELECT status, COUNT(*) AS n " + where + " GROUP BY status", (window,)):
        by_status[row["status"]] = row["n"]

    by_rule = [{"rule_id": row["rule_id"], "count": row["n"]} for row in conn.execute(
        "SELECT rule_id, COUNT(*) AS n " + where + " GROUP BY rule_id ORDER BY n DESC, rule_id ASC LIMIT 8",
        (window,))]

    top_targets = [{"target": row["target"], "count": row["n"]} for row in conn.execute(
        "SELECT target, COUNT(*) AS n " + where +
        " AND target IS NOT NULL AND target <> '' GROUP BY target ORDER BY n DESC, target ASC LIMIT 5",
        (window,))]

    day_counts = {row["day"]: row["n"] for row in conn.execute(
        "SELECT date(first_seen) AS day, COUNT(*) AS n " + where + " GROUP BY day", (window,))}
    today = datetime.now(timezone.utc).date()
    daily = []
    for offset in range(days - 1, -1, -1):
        day = (today - timedelta(days=offset)).isoformat()
        daily.append({"date": day, "count": day_counts.get(day, 0)})

    resolved = conn.execute(
        "SELECT COUNT(*) AS n, AVG((julianday(resolved_at) - julianday(first_seen)) * 24.0) AS hours "
        + where + " AND status = 'resolved' AND resolved_at IS NOT NULL", (window,)).fetchone()
    avg_hours = None
    if resolved["n"] and resolved["hours"] is not None:
        avg_hours = round(max(0.0, resolved["hours"]), 1)

    closed = by_status["resolved"] + by_status["false_positive"]
    false_positive_rate = round(by_status["false_positive"] * 100.0 / closed, 1) if closed else None

    soc_response.ensure_schema(conn)
    by_result = {name: 0 for name in RESPONSE_RESULTS}
    by_action = {}
    for row in conn.execute(
            "SELECT action, status, COUNT(*) AS n FROM soc_response_log "
            "WHERE created_at >= " + PERIOD_START + " GROUP BY action, status", (window,)):
        by_result[row["status"]] = by_result.get(row["status"], 0) + row["n"]
        by_action[row["action"]] = by_action.get(row["action"], 0) + row["n"]
    actions = [{"action": name, "count": count}
               for name, count in sorted(by_action.items(), key=lambda item: (-item[1], item[0]))]

    return {
        "days": days,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "totals": {"alerts": totals["alerts"], "open": totals["open_alerts"]},
        "by_severity": by_severity,
        "by_status": by_status,
        "by_rule": by_rule,
        "top_targets": top_targets,
        "daily": daily,
        "false_positive_rate": false_positive_rate,
        "avg_resolve_hours": avg_hours,
        "resolved_count": resolved["n"],
        "responses": {"total": sum(by_result.values()), "by_status": by_result, "by_action": actions},
    }


@soc_bp.route("/api/soc/report", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def soc_report():
    days, error = _report_days()
    if error:
        return _bad(error)
    conn = _connect()
    try:
        data = _build_report(conn, days)
    finally:
        conn.close()
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response, 200


def _csv_safe(value):
    """Stops spreadsheet programs from running a cell as a formula."""
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


@soc_bp.route("/api/soc/report.csv", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def soc_report_csv():
    days, error = _report_days()
    if error:
        return _bad(error)
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT a.id, a.first_seen, a.last_seen, a.severity, a.status, a.rule_id, a.title, a.target, "
            "a.occurrences, u.full_name AS assigned_name, a.resolved_at, a.mitre "
            "FROM soc_alerts a LEFT JOIN users u ON u.id = a.assigned_to "
            "WHERE a.first_seen >= " + PERIOD_START + " "
            "ORDER BY a.first_seen DESC, a.id DESC LIMIT ?",
            (_period_offset(days), MAX_CSV_ROWS)).fetchall()
    finally:
        conn.close()

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        writer.writerow([_csv_safe(row[key]) for key in CSV_KEYS])

    response = Response(buffer.getvalue(), mimetype="text/csv")
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = 'attachment; filename="soc_alerts_%dd.csv"' % days
    response.headers["Cache-Control"] = "no-store"
    return response
