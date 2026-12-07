"""Part 11.2 - AI Plan Builder.

Turns the web findings of a scan into a concrete, allow-listed confirmation
plan: for every finding that matches a redteam_catalog technique, a plan
item is proposed with a rationale. A human with an offensive-team role must
approve the plan (and each item) before anything is ever run; running still
goes through redteam_guard.check() as the final hard gate.

Rationale generation is currently a deterministic template (MockPlanner),
matching the AI-SOC pattern of staying on the mock provider until a real
API key is purchased (see ai_config / Module 10). Swapping in a real-LLM
planner later only means replacing _build_rationale(); the DB schema and
API do not change.
"""
import json

import ai_audit
import redteam_catalog
import redteam_db
import redteam_guard
import redteam_probers
import web_findings


class PlanBuildError(Exception):
    pass


# ------------------------------------------------------------------ rationale

def _build_rationale(technique_id, finding):
    """Deterministic (mock) rationale text for one plan item."""
    entry = redteam_catalog.TECHNIQUES.get(technique_id)
    name = entry[0] if entry else technique_id
    detail = finding.get("parameter") or finding.get("payload") or ""
    detail_part = f" (parameter/detail: {detail})" if detail else ""
    return (
        f"{name}. Selected because the scanner reported finding type "
        f"'{finding['type']}'{detail_part}, severity={finding.get('severity', 'info')}. "
        f"This technique only gathers confirmation evidence and is marked "
        f"non-destructive in the redteam catalog."
    )


def _target_detail(finding):
    parts = []
    if finding.get("port"):
        parts.append(f"port={finding['port']}")
    if finding.get("parameter"):
        parts.append(f"param={finding['parameter']}")
    if finding.get("payload"):
        parts.append(f"payload={finding['payload']}")
    return " ".join(parts) or "-"


# ------------------------------------------------------------------ building

def build_plan_from_scan(scan_id, target, created_by, db_path=None):
    """Match a scan's web findings to catalog techniques and create a plan.

    Returns (plan_id, item_count). Returns (None, 0) if no finding matched
    any known technique (nothing to plan).
    """
    findings = web_findings.load_findings(scan_id, db_path=db_path)
    if not findings:
        return None, 0

    proposed = []  # list of (technique_id, finding)
    seen = set()
    for finding in findings:
        for technique_id in redteam_catalog.classify_finding(finding["type"]):
            if not redteam_catalog.is_allowed(technique_id):
                continue  # extra safety: never propose a destructive technique
            key = (technique_id, _target_detail(finding))
            if key in seen:
                continue
            seen.add(key)
            proposed.append((technique_id, finding))

    if not proposed:
        return None, 0

    conn = redteam_db.connect() if db_path is None else _connect_with_path(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO redteam_plans (target, created_by, status, reason) "
            "VALUES (?, ?, 'pending', ?)",
            (target, created_by, f"Auto-built from scan_id={scan_id}"),
        )
        plan_id = cur.lastrowid
        for seq, (technique_id, finding) in enumerate(proposed, start=1):
            conn.execute(
                "INSERT INTO redteam_plan_items "
                "(plan_id, seq, technique_id, target_detail, target_url, rationale) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    plan_id,
                    seq,
                    technique_id,
                    _target_detail(finding),
                    finding.get("url") or "",
                    _build_rationale(technique_id, finding),
                ),
            )
        conn.commit()
        return plan_id, len(proposed)
    finally:
        conn.close()


def _connect_with_path(db_path):
    import ai_db
    conn = ai_db.connect(db_path)
    conn.executescript(redteam_db.SCHEMA)
    conn.commit()
    return conn


# ------------------------------------------------------------------ reading

def get_plan(plan_id, db_path=None):
    conn = redteam_db.connect() if db_path is None else _connect_with_path(db_path)
    try:
        plan = conn.execute(
            "SELECT * FROM redteam_plans WHERE id = ?", (plan_id,)
        ).fetchone()
        if not plan:
            return None
        items = conn.execute(
            "SELECT pi.*, "
            "(SELECT status FROM redteam_results r WHERE r.plan_item_id = pi.id "
            " ORDER BY r.id DESC LIMIT 1) AS last_result_status "
            "FROM redteam_plan_items pi WHERE pi.plan_id = ? ORDER BY pi.seq",
            (plan_id,),
        ).fetchall()
        return {
            "plan": dict(plan),
            "items": [dict(i) for i in items],
        }
    finally:
        conn.close()


def list_plans(status=None, limit=50, db_path=None):
    conn = redteam_db.connect() if db_path is None else _connect_with_path(db_path)
    try:
        if status:
            rows = conn.execute(
                "SELECT * FROM redteam_plans WHERE status = ? "
                "ORDER BY id DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM redteam_plans ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ------------------------------------------------------------------ decisions

def _set_plan_status(plan_id, new_status, decided_by, reason, db_path=None):
    conn = redteam_db.connect() if db_path is None else _connect_with_path(db_path)
    try:
        row = conn.execute(
            "SELECT status FROM redteam_plans WHERE id = ?", (plan_id,)
        ).fetchone()
        if not row:
            raise PlanBuildError(f"plan {plan_id} not found")
        if row["status"] != "pending":
            raise PlanBuildError(
                f"plan {plan_id} is '{row['status']}', not 'pending'"
            )
        conn.execute(
            "UPDATE redteam_plans SET status = ?, decided_by = ?, "
            "decided_at = datetime('now'), reason = COALESCE(?, reason) "
            "WHERE id = ?",
            (new_status, decided_by, reason, plan_id),
        )
        conn.commit()
    finally:
        conn.close()


def approve_plan(plan_id, decided_by, reason=None, db_path=None):
    _set_plan_status(plan_id, "approved", decided_by, reason, db_path=db_path)


def reject_plan(plan_id, decided_by, reason=None, db_path=None):
    _set_plan_status(plan_id, "rejected", decided_by, reason, db_path=db_path)


# ------------------------------------------------------------------ execution (staged)

# Real, live confirmation probes land in Part 11.3. For now, running an item
# still passes the hard safety gate (guard.check) so that approval flow and
# access control can be fully tested end-to-end before any live network
# code is added.
PROBERS = {
    "sqli_error_confirm": redteam_probers.sqli_error_confirm,
    "nosqli_confirm": redteam_probers.nosqli_confirm,
    "mass_assignment_confirm": redteam_probers.mass_assignment_confirm,
    "exposed_file_head_confirm": redteam_probers.exposed_file_head_confirm,
    "sqli_boolean_confirm": redteam_probers.sqli_boolean_confirm,
    "sqli_timing_confirm": redteam_probers.sqli_timing_confirm,
    "cmdi_marker_confirm": redteam_probers.cmdi_marker_confirm,
    "ssti_marker_confirm": redteam_probers.ssti_marker_confirm,
    "idor_safe_probe": redteam_probers.idor_safe_probe,
    "ssrf_safe_target_confirm": redteam_probers.ssrf_safe_target_confirm,
    "jwt_alg_none_confirm": redteam_probers.jwt_alg_none_confirm,
    "version_banner_confirm": redteam_probers.version_banner_confirm,
}  # technique_id -> callable(target, target_detail, target_url) -> (status, evidence)


def run_plan_item(item_id, target, db_path=None):
    """Run one approved plan item. Always passes through redteam_guard first.

    Returns the result dict that was stored. Raises PlanBuildError if the
    item or its parent plan is not in a runnable state, and
    redteam_guard.GuardRejected if the guard refuses the run.
    """
    conn = redteam_db.connect() if db_path is None else _connect_with_path(db_path)
    try:
        item = conn.execute(
            "SELECT pi.*, p.status AS plan_status, p.target AS plan_target "
            "FROM redteam_plan_items pi "
            "JOIN redteam_plans p ON p.id = pi.plan_id "
            "WHERE pi.id = ?",
            (item_id,),
        ).fetchone()
        if not item:
            raise PlanBuildError(f"plan item {item_id} not found")
        if item["plan_status"] != "approved":
            raise PlanBuildError(
                f"plan {item['plan_id']} is '{item['plan_status']}', not 'approved'"
            )

        # Hard safety gate. Raises GuardRejected if not allowed; we do not
        # catch it here, so the caller (API layer) sees the rejection.
        redteam_guard.check(item["technique_id"], target)

        prober = PROBERS.get(item["technique_id"])
        if prober:
            status, evidence = prober(target, item["target_detail"], item["target_url"])
        else:
            status, evidence = (
                "inconclusive",
                "Live probe for this technique is not implemented yet "
                "(scheduled for Part 11.3); guard check passed.",
            )

        cur = conn.execute(
            "INSERT INTO redteam_results (plan_item_id, status, evidence) "
            "VALUES (?, ?, ?)",
            (item_id, status, evidence),
        )
        ai_audit.record(conn, "redteam_probe_run", "system", {
            "plan_item_id": item_id,
            "technique_id": item["technique_id"],
            "target": target,
            "status": status,
        })
        conn.commit()
        return {
            "id": cur.lastrowid,
            "plan_item_id": item_id,
            "status": status,
            "evidence": evidence,
        }
    finally:
        conn.close()
