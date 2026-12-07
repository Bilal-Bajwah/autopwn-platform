"""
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

BUILD_RUN_ROLES = ("admin", "senior_offensive")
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
