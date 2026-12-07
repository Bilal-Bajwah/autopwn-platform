"""
dashboard_api.py - Extra endpoints used by the AutoPwn dashboard.

  GET   /api/remediation/log         scoped list of remediation entries
  GET   /api/remediation/log/<id>    details of one entry (never includes backup data)
  PATCH /api/admin/users/<id>        change a user's role or supervisor (admin only)

Access control comes from rbac.access_required, so every request is checked
against the database (role, account status and password-change state).
"""

from flask import Blueprint, g, jsonify, request

from database import get_connection
from authorization_requests import extract_domain
from rbac import (
    ALL_ROLES, OFFENSIVE_ROLES, access_required, admin_user_required,
    scan_access_denied, user_access_required, visible_owner_ids,
)

dash_bp = Blueprint("dashboard_api", __name__)

REMEDIATION_STATUSES = (
    "pending_approval", "applied", "rejected", "failed",
    "advisory_only", "rolled_back", "in_progress", "dry_run",
)
LIST_COLUMNS = (
    "r.id, r.scan_id, r.vulnerability_id, r.cve_id, r.category, r.status, "
    "r.target_ip, r.requested_at, r.applied_at, r.approved_by, r.approved_at, "
    "r.fix_version, r.duration_ms"
)
DETAIL_COLUMNS = LIST_COLUMNS + ", r.output_log, r.rollback_output"
MAX_LOG_CHARS = 6000

ASSIGNABLE_ROLES = ("senior_offensive", "junior_offensive", "senior_defensive", "junior_defensive")
SUPERVISOR_ROLE = {
    "junior_offensive": "senior_offensive",
    "junior_defensive": "senior_defensive",
}


def _bad_request(message):
    return jsonify({"error": message}), 400


@dash_bp.route("/api/scans/<int:scan_id>/web-findings", methods=["GET"])
@access_required(ALL_ROLES)
def web_findings_list(scan_id):
    """m9r: Module 8 web-vulnerability findings for one scan, with
    remediation guidance attached and a prioritised roadmap."""
    from web_findings import load_findings, severity_summary
    from remediation_view import enrich_findings, build_roadmap

    denied = scan_access_denied(scan_id)
    if denied:
        return denied

    findings = load_findings(scan_id)
    enriched = enrich_findings(findings)
    return jsonify({
        "scan_id": scan_id,
        "count": len(findings),
        "severity_summary": severity_summary(findings),
        "findings": enriched,
        "roadmap": build_roadmap(findings),
    })


@dash_bp.route("/api/remediation/log", methods=["GET"])
@access_required(*ALL_ROLES)
def remediation_log_list():
    status = (request.args.get("status") or "").strip()
    scan_id = request.args.get("scan_id", type=int)
    limit = max(1, min(request.args.get("limit", default=200, type=int), 500))

    if status and status not in REMEDIATION_STATUSES:
        return _bad_request("Unknown status filter")

    clauses, params = [], []
    owners = visible_owner_ids()
    if owners is not None:
        if not owners:
            return jsonify([]), 200
        clauses.append("s.user_id IN (" + ",".join("?" * len(owners)) + ")")
        params.extend(sorted(owners))
    if status:
        clauses.append("r.status = ?")
        params.append(status)
    if scan_id is not None:
        clauses.append("r.scan_id = ?")
        params.append(scan_id)

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    query = (
        "SELECT " + LIST_COLUMNS + " FROM remediation_log r "
        "LEFT JOIN scans s ON s.id = r.scan_id " + where +
        " ORDER BY r.requested_at DESC, r.id DESC LIMIT ?"
    )
    params.append(limit)

    conn = get_connection()
    try:
        rows = conn.execute(query, params).fetchall()
    finally:
        conn.close()
    return jsonify([dict(row) for row in rows]), 200


@dash_bp.route("/api/remediation/log/<int:log_id>", methods=["GET"])
@access_required(*ALL_ROLES)
def remediation_log_detail(log_id):
    not_found = (jsonify({"error": f"Remediation entry #{log_id} not found"}), 404)
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT " + DETAIL_COLUMNS + " FROM remediation_log r WHERE r.id = ?", (log_id,)
        ).fetchone()
    finally:
        conn.close()
    if row is None or scan_access_denied(row["scan_id"]):
        return not_found

    entry = dict(row)
    for field in ("output_log", "rollback_output"):
        value = entry.get(field) or ""
        if len(value) > MAX_LOG_CHARS:
            value = value[:MAX_LOG_CHARS] + "\n... (truncated)"
        entry[field] = value
    return jsonify(entry), 200


@dash_bp.route("/api/admin/users/<int:user_id>", methods=["PATCH"])
@access_required()
def update_user(user_id):
    principal = g.principal
    if principal["type"] != "user":
        return jsonify({"error": "User management requires an interactive administrator session."}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return _bad_request("A JSON object with role and/or manager_id is required")
    if set(data) - {"role", "manager_id"}:
        return _bad_request("Only role and manager_id can be changed")

    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT id, email, role, is_admin, manager_id FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            return jsonify({"error": "User not found"}), 404
        if user["is_admin"] or user["role"] == "admin":
            return _bad_request("The administrator account cannot be modified here")

        new_role = data.get("role", user["role"])
        new_manager = data["manager_id"] if "manager_id" in data else user["manager_id"]

        if new_role not in ASSIGNABLE_ROLES:
            return _bad_request("Role must be one of: " + ", ".join(ASSIGNABLE_ROLES))

        required_role = SUPERVISOR_ROLE.get(new_role)
        if required_role:
            if new_manager is None:
                return _bad_request("A supervisor is required for junior accounts")
            if isinstance(new_manager, bool) or not isinstance(new_manager, int):
                return _bad_request("manager_id must be a number")
            manager = conn.execute(
                "SELECT id, role, account_status FROM users WHERE id = ?", (new_manager,)
            ).fetchone()
            if manager is None or manager["role"] != required_role or manager["account_status"] != "active":
                return _bad_request(f"The supervisor must be an active '{required_role}' account")
        elif new_manager is not None:
            return _bad_request("Senior accounts cannot have a supervisor")

        if new_role != user["role"]:
            team_size = conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE manager_id = ?", (user_id,)
            ).fetchone()["n"]
            if team_size:
                return _bad_request("Reassign this user's team members before changing their role")

        if new_role == user["role"] and new_manager == user["manager_id"]:
            return jsonify({"message": "No changes were needed.", "changed": False}), 200

        conn.execute(
            "UPDATE users SET role = ?, manager_id = ? WHERE id = ?", (new_role, new_manager, user_id)
        )
        conn.commit()
    finally:
        conn.close()

    from auth_system import log_audit_event
    log_audit_event(
        "user_updated",
        user_id=user_id,
        target=user["email"],
        reason=f"role {user['role']} -> {new_role}; supervisor {user['manager_id']} -> {new_manager}",
        decided_by=f"admin:{principal['user_id']}",
    )
    return jsonify({
        "message": "User updated.",
        "changed": True,
        "user": {"id": user_id, "role": new_role, "manager_id": new_manager},
    }), 200


REQUEST_DECISIONS = (
    "pending", "auto_approved", "auto_rejected", "manual_queue", "admin_approved", "admin_rejected",
)


@dash_bp.route("/api/admin/requests", methods=["GET"])
@admin_user_required
def list_all_requests():
    """Every target authorization request with its requester, newest first."""
    limit = max(1, min(request.args.get("limit", default=100, type=int), 500))
    decision = (request.args.get("decision") or "").strip()
    if decision and decision not in REQUEST_DECISIONS:
        return _bad_request("Unknown decision filter")

    where, params = "", []
    if decision:
        where = "WHERE ar.decision = ?"
        params.append(decision)

    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT ar.id, ar.target, ar.target_type, ar.verification_method, ar.verification_status, "
            "ar.risk_score, ar.decision, ar.created_at, ar.decided_at, ar.expires_at, "
            "u.id AS user_id, u.full_name, u.email "
            "FROM authorization_requests ar JOIN users u ON u.id = ar.user_id " + where +
            " ORDER BY ar.id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
    finally:
        conn.close()
    return jsonify([dict(row) for row in rows]), 200


@dash_bp.route("/api/targets/<int:request_id>/instructions", methods=["GET"])
@user_access_required(*OFFENSIVE_ROLES)
def request_instructions(request_id):
    """The DNS TXT record a requester must publish to prove ownership of a domain."""
    user_id = g.principal["user_id"]
    conn = get_connection()
    try:
        req = conn.execute(
            "SELECT id, target, verification_method FROM authorization_requests WHERE id = ? AND user_id = ?",
            (request_id, user_id),
        ).fetchone()
        if req is None:
            return jsonify({"error": "Authorization request not found"}), 404
        if req["verification_method"] != "dns_txt":
            return _bad_request("This request does not use DNS verification")
        token = conn.execute(
            "SELECT token FROM verification_tokens "
            "WHERE user_id = ? AND purpose = 'domain_ownership' AND target_ref = ? ORDER BY id DESC LIMIT 1",
            (user_id, req["target"]),
        ).fetchone()
    finally:
        conn.close()

    if token is None:
        return jsonify({"error": "No verification token found for this request"}), 404
    domain = extract_domain(req["target"]) or req["target"]
    return jsonify({"record_name": f"_autopwn-verify.{domain}", "record_value": token["token"]}), 200


@dash_bp.route("/api/whitelist/<int:entry_id>", methods=["DELETE"])
@admin_user_required
def remove_whitelist_entry(entry_id):
    """Removes one whitelist entry (an authorized target) immediately."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, ip_or_cidr FROM whitelisted_targets WHERE id = ?", (entry_id,)
        ).fetchone()
        if row is None:
            return jsonify({"error": "Whitelist entry not found"}), 404
        conn.execute("DELETE FROM whitelisted_targets WHERE id = ?", (entry_id,))
        conn.commit()
    finally:
        conn.close()

    from auth_system import log_audit_event
    log_audit_event(
        "whitelist_removed",
        target=row["ip_or_cidr"],
        reason="Removed by administrator",
        decided_by=f"admin:{g.principal['user_id']}",
    )
    return jsonify({"message": f"{row['ip_or_cidr']} removed from the whitelist."}), 200
