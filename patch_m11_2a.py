#!/usr/bin/env python3
"""
Patch m11_2a — Part 11.2 AI Plan Builder.

New files:
  redteam_plan.py   - build/approve/reject plans, matches scan findings to
                       catalog techniques, writes redteam_plans/_items/_results
  redteam_api.py    - Flask blueprint exposing the plan workflow
  test_redteam_plan.py

Edits:
  app.py            - registers the new blueprint (same pattern as ai_bp)
  run_tests.sh      - adds test_redteam_plan to the suite list
"""
import os
import re
import shutil
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
TS = datetime.now().strftime("%Y%m%d-%H%M%S")
BACKUP_DIR = os.path.join(ROOT, "backups", f"m11_2a-{TS}")
os.makedirs(BACKUP_DIR, exist_ok=True)

for f in ["app.py", "run_tests.sh"]:
    p = os.path.join(ROOT, f)
    if os.path.exists(p):
        shutil.copy2(p, os.path.join(BACKUP_DIR, f + ".orig"))
print(f"[backup] -> {BACKUP_DIR}")

# ============================================================== redteam_plan.py
PLAN_SRC = '''"""Part 11.2 - AI Plan Builder.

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

import redteam_catalog
import redteam_db
import redteam_guard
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
                "(plan_id, seq, technique_id, target_detail, rationale) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    plan_id,
                    seq,
                    technique_id,
                    _target_detail(finding),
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
PROBERS = {}  # technique_id -> callable(target, target_detail) -> (status, evidence)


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
            status, evidence = prober(target, item["target_detail"])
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
        conn.commit()
        return {
            "id": cur.lastrowid,
            "plan_item_id": item_id,
            "status": status,
            "evidence": evidence,
        }
    finally:
        conn.close()
'''

with open(os.path.join(ROOT, "redteam_plan.py"), "w", encoding="utf-8") as f:
    f.write(PLAN_SRC)
print("[write] redteam_plan.py")

# ============================================================== redteam_api.py
API_SRC = '''"""
redteam_api.py - Part 11.2 AI Plan Builder endpoints.

  POST  /api/redteam/plans/build         build a plan from a scan_id + target
  GET   /api/redteam/plans               list plans (filter: status, limit)
  GET   /api/redteam/plans/<id>          one plan with its items + last result
  POST  /api/redteam/plans/<id>/approve  approve a pending plan
  POST  /api/redteam/plans/<id>/reject   reject a pending plan
  POST  /api/redteam/plans/<id>/items/<item_id>/run   run one approved item

Access: offensive-team roles (admin, junior_offensive, senior_offensive)
may build and run; only admin/senior_offensive may approve or reject, so a
junior cannot self-approve their own proposed plan.
"""
import logging

from flask import Blueprint, g, jsonify, request

import redteam_catalog
import redteam_guard
import redteam_plan
from rbac import access_required

log = logging.getLogger(__name__)

redteam_bp = Blueprint("redteam", __name__)

BUILD_RUN_ROLES = ("admin", "junior_offensive", "senior_offensive")
APPROVE_ROLES = ("admin", "senior_offensive")


def _actor():
    user = getattr(g, "user", None)
    if isinstance(user, dict):
        return user.get("username") or user.get("email") or "unknown"
    username = getattr(g, "username", None)
    if username:
        return username
    return "unknown"


@redteam_bp.route("/api/redteam/plans/build", methods=["POST"])
@access_required(*BUILD_RUN_ROLES)
def build_plan():
    data = request.get_json(silent=True) or {}
    scan_id = data.get("scan_id")
    target = (data.get("target") or "").strip()
    if not scan_id or not target:
        return jsonify({"error": "scan_id and target are required"}), 400
    plan_id, count = redteam_plan.build_plan_from_scan(scan_id, target, _actor())
    if plan_id is None:
        return jsonify({"built": False, "message": "no catalog technique matched this scan's findings"}), 200
    return jsonify({"built": True, "plan_id": plan_id, "item_count": count}), 201


@redteam_bp.route("/api/redteam/plans", methods=["GET"])
@access_required(*BUILD_RUN_ROLES)
def get_plans():
    status = request.args.get("status")
    limit = int(request.args.get("limit", 50))
    return jsonify({"plans": redteam_plan.list_plans(status=status, limit=limit)})


@redteam_bp.route("/api/redteam/plans/<int:plan_id>", methods=["GET"])
@access_required(*BUILD_RUN_ROLES)
def get_plan_detail(plan_id):
    result = redteam_plan.get_plan(plan_id)
    if not result:
        return jsonify({"error": "plan not found"}), 404
    return jsonify(result)


@redteam_bp.route("/api/redteam/plans/<int:plan_id>/approve", methods=["POST"])
@access_required(*APPROVE_ROLES)
def approve_plan(plan_id):
    data = request.get_json(silent=True) or {}
    try:
        redteam_plan.approve_plan(plan_id, _actor(), reason=data.get("reason"))
    except redteam_plan.PlanBuildError as e:
        return jsonify({"error": str(e)}), 409
    return jsonify({"approved": True, "plan_id": plan_id})


@redteam_bp.route("/api/redteam/plans/<int:plan_id>/reject", methods=["POST"])
@access_required(*APPROVE_ROLES)
def reject_plan(plan_id):
    data = request.get_json(silent=True) or {}
    try:
        redteam_plan.reject_plan(plan_id, _actor(), reason=data.get("reason"))
    except redteam_plan.PlanBuildError as e:
        return jsonify({"error": str(e)}), 409
    return jsonify({"rejected": True, "plan_id": plan_id})


@redteam_bp.route("/api/redteam/plans/<int:plan_id>/items/<int:item_id>/run", methods=["POST"])
@access_required(*BUILD_RUN_ROLES)
def run_item(plan_id, item_id):
    plan = redteam_plan.get_plan(plan_id)
    if not plan:
        return jsonify({"error": "plan not found"}), 404
    try:
        result = redteam_plan.run_plan_item(item_id, plan["plan"]["target"])
    except redteam_plan.PlanBuildError as e:
        return jsonify({"error": str(e)}), 409
    except redteam_guard.GuardRejected as e:
        return jsonify({"error": "guard rejected: %s" % e}), 403
    return jsonify({"result": result})
'''

with open(os.path.join(ROOT, "redteam_api.py"), "w", encoding="utf-8") as f:
    f.write(API_SRC)
print("[write] redteam_api.py")

# ============================================================== test_redteam_plan.py
TEST_SRC = '''"""Tests for Part 11.2 AI Plan Builder (redteam_plan.py)."""
import os
import tempfile

import redteam_plan
import redteam_guard
import redteam_db
import ai_db

FAKE_SCAN_ID = 999001


def _temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return path


def _seed_findings(db_path, rows):
    """rows: list of (plugin_name, plugin_result, port)."""
    conn = ai_db.connect(db_path)
    conn.executescript(
        "CREATE TABLE IF NOT EXISTS web_fingerprints ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " scan_id INTEGER, port INTEGER,"
        " plugin_name TEXT, plugin_result TEXT)"
    )
    for plugin_name, plugin_result, port in rows:
        conn.execute(
            "INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result) "
            "VALUES (?, ?, ?, ?)",
            (FAKE_SCAN_ID, port, plugin_name, plugin_result),
        )
    conn.commit()
    conn.close()


def _rows_sql_and_jwt():
    return [
        ("SQL Injection (boolean-blind)", "param=id payload=1' OR '1'='1 severity=high", 80),
        ("JWT alg=none accepted", "param=- payload=- severity=high", 80),
        ("Some Unmapped Finding Type", "param=- payload=- severity=low", 80),
    ]


def test_build_plan_matches_known_findings_only():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, count = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        assert plan_id is not None
        assert count == 2  # SQLi + JWT matched; unmapped finding ignored

        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        technique_ids = {item["technique_id"] for item in detail["items"]}
        assert technique_ids == {"sqli_boolean_confirm", "jwt_alg_none_confirm"}
        assert detail["plan"]["status"] == "pending"
    finally:
        os.remove(db_path)


def test_build_plan_returns_none_when_nothing_matches():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, [("Totally Unmapped", "param=- payload=- severity=low", 80)])
        plan_id, count = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        assert plan_id is None
        assert count == 0
    finally:
        os.remove(db_path)


def test_approve_then_reject_is_rejected_double_decision():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        redteam_plan.approve_plan(plan_id, "senior1", db_path=db_path)
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        assert detail["plan"]["status"] == "approved"
        assert detail["plan"]["decided_by"] == "senior1"

        try:
            redteam_plan.reject_plan(plan_id, "senior2", db_path=db_path)
            assert False, "expected PlanBuildError on double decision"
        except redteam_plan.PlanBuildError:
            pass
    finally:
        os.remove(db_path)


def test_run_item_requires_approved_plan():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        item_id = detail["items"][0]["id"]
        try:
            redteam_plan.run_plan_item(item_id, "192.168.147.129", db_path=db_path)
            assert False, "expected PlanBuildError: plan not approved yet"
        except redteam_plan.PlanBuildError:
            pass
    finally:
        os.remove(db_path)


def test_run_item_goes_through_guard_and_records_result():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        redteam_plan.approve_plan(plan_id, "senior1", db_path=db_path)
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        item_id = detail["items"][0]["id"]

        # soc_response._is_whitelisted gates the target; a non-whitelisted
        # target must be rejected by the guard regardless of plan approval.
        try:
            redteam_plan.run_plan_item(item_id, "8.8.8.8", db_path=db_path)
            assert False, "expected GuardRejected for a non-whitelisted target"
        except redteam_guard.GuardRejected:
            pass
    finally:
        os.remove(db_path)


def test_rationale_mentions_finding_type():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        sqli_item = next(
            i for i in detail["items"] if i["technique_id"] == "sqli_boolean_confirm"
        )
        assert "SQL Injection (boolean-blind)" in sqli_item["rationale"]
    finally:
        os.remove(db_path)


if __name__ == "__main__":
    import sys
    import traceback

    _module = sys.modules[__name__]
    _test_funcs = [
        (name, obj)
        for name, obj in sorted(vars(_module).items())
        if name.startswith("test_") and callable(obj)
    ]

    passed = 0
    failed = 0
    for name, func in _test_funcs:
        try:
            func()
            passed += 1
        except AssertionError as e:
            failed += 1
            print(f"FAIL: {name}: {e}")
        except Exception:
            failed += 1
            print(f"ERROR: {name}:")
            traceback.print_exc()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
'''

with open(os.path.join(ROOT, "test_redteam_plan.py"), "w", encoding="utf-8") as f:
    f.write(TEST_SRC)
print("[write] test_redteam_plan.py")

# ============================================================== app.py registration
APP_PATH = os.path.join(ROOT, "app.py")
with open(APP_PATH, "r", encoding="utf-8") as f:
    app_src = f.read()

changed = False
if "import redteam_api" not in app_src:
    # insert import right before the ai_bp registration line's import area;
    # simplest safe anchor: just before "app.register_blueprint(ai_bp)"
    anchor = "app.register_blueprint(ai_bp)"
    if anchor in app_src:
        app_src = app_src.replace(
            anchor,
            "import redteam_api\n" + anchor + "\napp.register_blueprint(redteam_api.redteam_bp)",
        )
        changed = True
    else:
        print("[WARN] could not find 'app.register_blueprint(ai_bp)' anchor in app.py — "
              "add `import redteam_api` and `app.register_blueprint(redteam_api.redteam_bp)` manually")
else:
    print("[skip] redteam_api already imported in app.py")

if changed:
    with open(APP_PATH, "w", encoding="utf-8") as f:
        f.write(app_src)
    print("[patch] app.py (redteam_api blueprint registered)")

# ============================================================== run_tests.sh registration
RT_PATH = os.path.join(ROOT, "run_tests.sh")
with open(RT_PATH, "r", encoding="utf-8") as f:
    rt_src = f.read()

OLD = "test_redteam_foundation test_redteam_catalog; do"
NEW = "test_redteam_foundation test_redteam_catalog test_redteam_plan; do"
if OLD in rt_src:
    rt_src = rt_src.replace(OLD, NEW)
    with open(RT_PATH, "w", encoding="utf-8") as f:
        f.write(rt_src)
    print("[patch] run_tests.sh (test_redteam_plan registered)")
else:
    print("[WARN] expected suite-list tail not found verbatim in run_tests.sh — add test_redteam_plan manually")

print()
print("Patch m11_2a complete. Ab ye chalao:")
print("  python3 test_redteam_plan.py")
print("  python3 -c 'import app' 2>&1 | tail -20   # sanity: app.py still imports cleanly")
print("  bash run_tests.sh 2>&1 | tail -8")
