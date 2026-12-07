"""AutoPwn application entry point: creates the Flask app, registers the blueprints and serves the core scan, pipeline, remediation and report routes."""

from dotenv import load_dotenv
load_dotenv()  # m9v: load SMTP_HOST etc. from a local .env file if present

from input_handler import normalize_target
from risk_engine import compute_scan_risk, export_risk_report
import logging
import time
import os
from functools import wraps
from collections import defaultdict
from flask import Flask, jsonify, request, render_template, send_file, g
from config import FLASK_HOST, FLASK_PORT, DEBUG_MODE
from database import init_db, get_all_scans, get_scan_details
from remediation_engine import (
    remediate_vulnerability, approve_and_apply, reject_fix, rollback_fix,
    get_remediation_summary_for_scan, get_log_entry
)
from scanner.authorization import (
    add_whitelisted_target,
    get_whitelisted_targets,
    is_ip_whitelisted
)
from scanner.recon_pipeline import run_recon
from report_generator import generate_technical_report, generate_executive_report
from pipeline import start_pipeline, get_job_status
from attack_path_engine import build_attack_graph, export_attack_graph_html
from whitelist_service import validate_whitelist_entry, WhitelistError
from host_guard import is_platform_host

# ============================================================
# LOGGING SETUP
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("autopwn")

# ============================================================
# APP SETUP
# ============================================================
app = Flask(__name__)
from security_config import (
    load_secret_key, configure_session, configure_cors, install_request_guards,
)
app.secret_key = load_secret_key()
configure_session(app)
install_request_guards(app)
from auth_system import auth_bp
app.register_blueprint(auth_bp)
from two_factor import tf_bp
app.register_blueprint(tf_bp)
from authorization_requests import targets_bp
app.register_blueprint(targets_bp)
from admin_panel import admin_bp, register_kill_switch_guard
app.register_blueprint(admin_bp)
register_kill_switch_guard(app)
# Role-based access control (Red Team / Blue Team).
from rbac import (
    access_required, scan_access_denied, filter_scans_for_principal,
    is_owner_visible, actor_label, audit_event,
    OFFENSIVE_ROLES, DEFENSIVE_ROLES, ALL_ROLES,
)

# Dashboard API: remediation log and user management.
from dashboard_api import dash_bp
app.register_blueprint(dash_bp)
from soc_api import soc_bp
app.register_blueprint(soc_bp)
from ai_api import ai_bp
import redteam_api
app.register_blueprint(ai_bp)
app.register_blueprint(redteam_api.redteam_bp)

# ---------- FEATURE 3: CORS Setup ----------
from log_mask import install_token_mask
install_token_mask()

configure_cors(app)

# ============================================================
# ACCESS CONTROL: roles and API access are enforced by rbac.access_required
# (the legacy shared API key was removed in Module 7).
# ============================================================


# ============================================================
# FEATURE 2: RATE LIMITING (simple in-memory)
# ============================================================
RATE_LIMIT = 60          # requests
RATE_WINDOW = 60         # seconds
_rate_store = defaultdict(list)

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.remote_addr or "unknown"
        now = time.time()
        # purane requests hatao
        _rate_store[ip] = [t for t in _rate_store[ip] if now - t < RATE_WINDOW]
        if len(_rate_store[ip]) >= RATE_LIMIT:
            logger.warning(f"Rate limit exceeded for {ip}")
            return jsonify({"error": "Rate limit exceeded. Try again later."}), 429
        _rate_store[ip].append(now)
        return f(*args, **kwargs)
    return decorated


# ============================================================
# FEATURE 4: REQUEST LOGGING MIDDLEWARE
# ============================================================
@app.before_request
def log_request_start():
    g.start_time = time.time()
    logger.info(f"→ {request.method} {request.path} from {request.remote_addr}")

@app.after_request
def log_request_end(response):
    duration = (time.time() - g.start_time) * 1000 if hasattr(g, "start_time") else 0
    logger.info(
        f"← {request.method} {request.path} "
        f"[{response.status_code}] {duration:.1f}ms"
    )
    return response


# ============================================================
# FEATURE 10: GLOBAL ERROR HANDLERS
# ============================================================
@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found"}), 404

@app.errorhandler(500)
def server_error(e):
    logger.exception("Internal server error")
    return jsonify({"error": "Internal server error"}), 500


# ============================================================
# INIT
# ============================================================
init_db()

# ============================================================
# BASIC ROUTES
# ============================================================
@app.route('/')
def home():
    return "AutoPwn Platform - Server is running!"


@app.route('/api/health')
def health_check():
    return jsonify({
        "status": "ok",
        "message": "AutoPwn backend is running",
        "version": "v1"
    })


# ============================================================
# FEATURE 5: METRICS ENDPOINT
# ============================================================
@app.route('/api/metrics')
@access_required()
def metrics():
    scans = get_all_scans()
    whitelist = get_whitelisted_targets()
    return jsonify({
        "total_scans": len(scans),
        "total_whitelisted": len(whitelist),
        "uptime_info": "running",
        "rate_limit": f"{RATE_LIMIT} req / {RATE_WINDOW}s"
    })


# ============================================================
# FEATURE 7: API VERSIONING + FEATURE 6: PAGINATION
# ============================================================
@app.route('/api/v1/scans', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def list_scans_v1():
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 20))
    all_scans = filter_scans_for_principal(get_all_scans())
    total = len(all_scans)
    start = (page - 1) * per_page
    end = start + per_page
    return jsonify({
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": (total + per_page - 1) // per_page,
        "data": all_scans[start:end]
    })


# Purane route ko bhi rakha (backward compatible)
@app.route('/api/scans', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def list_scans():
    return jsonify(filter_scans_for_principal(get_all_scans()))


@app.route('/api/scans/<int:scan_id>', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def get_scan(scan_id):
    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    details = get_scan_details(scan_id)
    if not details:
        return jsonify({"error": f"Scan #{scan_id} not found"}), 404
    return jsonify(details)


# ============================================================
# FEATURE 10: SCAN DELETE + CANCEL
# ============================================================
@app.route('/api/scans/<int:scan_id>', methods=['DELETE'])
@access_required()
@rate_limit
def delete_scan(scan_id):
    details = get_scan_details(scan_id)
    if not details:
        return jsonify({"error": f"Scan #{scan_id} not found"}), 404
    # Deletion is intentionally not implemented so that the audit trail stays intact.
    logger.info(f"Scan #{scan_id} delete requested")
    return jsonify({"error": "Scan deletion is disabled to preserve the audit trail."}), 501


# ============================================================
# AUTHORIZATION & WHITELIST
# ============================================================
@app.route('/api/whitelist', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def list_whitelist():
    return jsonify(get_whitelisted_targets())


@app.route('/api/whitelist', methods=['POST'])
@access_required()
@rate_limit
def add_to_whitelist():
    data = request.get_json(silent=True) or {}
    ip_or_cidr = data.get("ip_or_cidr")
    note = data.get("note", "")

    if not ip_or_cidr:
        return jsonify({"error": "ip_or_cidr is required"}), 400

    try:
        ip_or_cidr = validate_whitelist_entry(ip_or_cidr)
    except WhitelistError as exc:
        return jsonify({"error": str(exc)}), 400
    note = note[:200] if isinstance(note, str) else ""

    success = add_whitelisted_target(ip_or_cidr, note)
    if success:
        logger.info(f"Whitelisted: {ip_or_cidr}")
        audit_event("whitelist_added", f"{ip_or_cidr} added to whitelist by {actor_label()}")
        return jsonify({"message": f"{ip_or_cidr} added to whitelist"}), 201
    return jsonify({"error": "Failed to add (maybe duplicate?)"}), 400


def _check_authorization(target_ip, authorization_confirmed):
    if not authorization_confirmed:
        return False, "Authorization not confirmed by user"
    if not is_ip_whitelisted(target_ip):
        return False, f"{target_ip} is not in the whitelisted range"
    return True, "Authorized"


def _resolve_and_authorize(data):
    raw_target = data.get("target") or data.get("target_ip")
    authorized_flag = data.get("authorization_confirmed", False)

    if not raw_target:
        return None, None, (jsonify({"error": "target is required"}), 400)

    try:
        target_obj = normalize_target(raw_target)
    except ValueError as e:
        return None, None, (jsonify({"error": str(e)}), 400)

    if target_obj.type == "cidr":
        return None, None, (jsonify({
            "error": "A CIDR range cannot be scanned directly here; "
                     "whitelist it via /api/whitelist, then scan a specific target inside it."
        }), 400)

    target_ip = target_obj.resolved_ip
    if is_platform_host(target_ip):
        return None, None, (jsonify({"error": "This address belongs to the platform host itself and cannot be assessed."}), 403)

    ok, reason = _check_authorization(target_ip, authorized_flag)
    if not ok:
        return None, None, (jsonify({"authorized": False, "reason": reason}), 403)

    return target_obj, target_ip, None


@app.route('/api/authorize', methods=['POST'])
@access_required(*OFFENSIVE_ROLES)
@rate_limit
def check_authorization():
    data = request.get_json(silent=True) or {}
    target_obj, target_ip, error = _resolve_and_authorize(data)
    if error:
        return error
    return jsonify({
        "authorized": True,
        "message": "Authorized",
        "target": target_obj.to_dict()
    }), 200


# ============================================================
# RECON
# ============================================================
from rate_limiter import check_scan_allowed, record_scan_activity
from anomaly_engine import check_rapid_fire_scanning


@app.route('/api/scan', methods=['POST'])
@access_required(*OFFENSIVE_ROLES)
@rate_limit
def start_scan():
    data = request.get_json(silent=True) or {}
    target_obj, target_ip, error = _resolve_and_authorize(data)
    if error:
        return error

    # Administrators and the automation key are trusted, so they are not rate limited.
    owner_user_id = None if g.principal["is_admin"] else g.principal.get("user_id")
    if owner_user_id is not None:
        allowed, limit_message = check_scan_allowed(owner_user_id)
        if not allowed:
            return jsonify({"error": limit_message}), 429

    audit_event("scan_started", f"{actor_label()} started a scan of {target_ip}")
    try:
        scan_id = run_recon(target_ip, user_id=g.principal.get("user_id"))
    except Exception as e:
        logger.exception("Scan failed")
        return jsonify({"error": f"Scan failed: {str(e)}"}), 500

    if owner_user_id is not None:
        record_scan_activity(owner_user_id, target_ip)
        check_rapid_fire_scanning(owner_user_id)

    return jsonify({
        "authorized": True,
        "scan_id": scan_id,
        "resolved_target": target_obj.to_dict(),
        "message": f"Recon completed for {target_ip}"
    }), 200


# ============================================================
# REMEDIATION
# ============================================================
@app.route('/api/remediate', methods=['POST'])
@access_required(*DEFENSIVE_ROLES)
@rate_limit
def remediate_scan():
    data = request.get_json(silent=True) or {}
    scan_id = data.get("scan_id")

    if not scan_id:
        return jsonify({"error": "scan_id is required"}), 400

    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    scan_details = get_scan_details(scan_id)
    if scan_details is None:
        return jsonify({"error": f"scan_id {scan_id} not found"}), 404

    target_ip = scan_details["scan"]["target_ip"]
    if is_platform_host(target_ip):
        return jsonify({"error": "This address belongs to the platform host itself; remediation is blocked."}), 403
    vulnerabilities = scan_details["vulnerabilities"]

    if not vulnerabilities:
        return jsonify({
            "scan_id": scan_id,
            "message": "No vulnerabilities found for this scan. Nothing to remediate.",
            "results": []
        }), 200

    results = []
    for vuln in vulnerabilities:
        cve_id = vuln.get("cve_id") or "N/A-Intentional-Backdoor"
        try:
            outcome = remediate_vulnerability(
                scan_id=scan_id,
                vulnerability_id=vuln["id"],
                cve_id=cve_id,
                target_ip=target_ip
            )
            results.append(outcome)
        except Exception as e:
            logger.exception(f"Remediation failed for vuln_id={vuln['id']}")
            results.append({
                "cve_id": cve_id,
                "vulnerability_id": vuln["id"],
                "status": "failed",
                "message": f"Remediation error: {str(e)}"
            })

    return jsonify({
        "scan_id": scan_id,
        "target_ip": target_ip,
        "total_vulnerabilities": len(vulnerabilities),
        "results": results
    }), 200


def _resolve_remediation_target(log_id):
    """
    Returns (target_ip, error_response). The target always comes from the stored
    remediation entry, never from the client, and it must still be whitelisted.
    """
    entry = get_log_entry(log_id)
    if entry is None:
        return None, (jsonify({"error": f"Remediation entry #{log_id} not found"}), 404)
    denied = scan_access_denied(entry["scan_id"])
    if denied:
        return None, denied

    target_ip = entry.get("target_ip")
    if not target_ip:
        details = get_scan_details(entry["scan_id"])
        target_ip = details["scan"]["target_ip"] if details else None
    if not target_ip:
        return None, (jsonify({"error": "The remediation entry has no target recorded."}), 409)

    body = request.get_json(silent=True)
    supplied = body.get("target_ip") if isinstance(body, dict) else None
    if supplied and supplied != target_ip:
        return None, (jsonify({"error": "target_ip does not match the remediation entry."}), 400)
    if is_platform_host(target_ip):
        return None, (jsonify({"error": "This address belongs to the platform host itself and cannot be changed."}), 403)
    if not is_ip_whitelisted(target_ip):
        return None, (jsonify({"error": f"{target_ip} is not in the whitelisted range"}), 403)
    return target_ip, None


@app.route('/api/remediation/approve/<int:log_id>', methods=['POST'])
@access_required("senior_defensive")
@rate_limit
def remediation_approve(log_id):
    approved_by = actor_label()
    target_ip, error = _resolve_remediation_target(log_id)
    if error:
        return error
    result = approve_and_apply(log_id, target_ip, approved_by)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


@app.route('/api/remediation/reject/<int:log_id>', methods=['POST'])
@access_required("senior_defensive")
@rate_limit
def remediation_reject(log_id):
    data = request.get_json() or {}
    rejected_by = actor_label()
    reason = data.get("reason", "")

    result = reject_fix(log_id, rejected_by, reason)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


@app.route('/api/remediation/rollback/<int:log_id>', methods=['POST'])
@access_required("senior_defensive")
@rate_limit
def remediation_rollback(log_id):
    rolled_back_by = actor_label()
    target_ip, error = _resolve_remediation_target(log_id)
    if error:
        return error
    result = rollback_fix(log_id, target_ip, rolled_back_by)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


@app.route('/api/remediation/summary/<int:scan_id>', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def remediation_summary(scan_id):
    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    summary = [
        {key: value for key, value in entry.items() if key != "backup_data"}
        for entry in get_remediation_summary_for_scan(scan_id)
    ]
    return jsonify({
        "scan_id": scan_id,
        "count": len(summary),
        "remediation_log": summary
    }), 200


# ============================================================
# REPORTS
# ============================================================
@app.route('/api/report/<int:scan_id>', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def get_report(scan_id):
    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    report_type = request.args.get('type', 'technical')
    try:
        if report_type == 'executive':
            filepath = generate_executive_report(scan_id)
        else:
            filepath = generate_technical_report(scan_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 404
    except Exception as e:
        logger.exception("Report generation failed")
        return jsonify({"error": f"Report generation failed: {str(e)}"}), 500

    return send_file(filepath, as_attachment=True)


# ============================================================
# DASHBOARD
# ============================================================
@app.route('/dashboard')
def dashboard():
    return render_template('index.html')


# ============================================================
# FEATURE 9: DASHBOARD STATS API
# ============================================================
@app.route('/api/v1/dashboard/stats', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def dashboard_stats():
    scans = filter_scans_for_principal(get_all_scans())
    whitelist = get_whitelisted_targets()
    return jsonify({
        "total_scans": len(scans),
        "total_whitelisted": len(whitelist),
        "recent_scans": scans[-5:] if scans else [],
    })


# ============================================================
# PIPELINE
# ============================================================
@app.route('/api/pipeline/start', methods=['POST'])
@access_required(*OFFENSIVE_ROLES)
@rate_limit
def pipeline_start():
    data = request.get_json(silent=True) or {}
    target_obj, target_ip, error = _resolve_and_authorize(data)
    if error:
        return error

    principal = g.principal
    user_id = principal.get("user_id")
    # Administrators and the automation key are trusted: no rate limit and the full pipeline.
    # Red Team accounts get reconnaissance only; remediation belongs to the Blue Team.
    limited = user_id is not None and not principal["is_admin"]
    auto_remediate = bool(principal["is_admin"])

    if limited:
        allowed, limit_message = check_scan_allowed(user_id)
        if not allowed:
            return jsonify({"error": limit_message}), 429

    job_id = start_pipeline(target_ip, user_id=user_id, auto_remediate=auto_remediate)
    if limited:
        record_scan_activity(user_id, target_ip)
        check_rapid_fire_scanning(user_id)

    mode = "full" if auto_remediate else "reconnaissance-only"
    audit_event("pipeline_started", f"{actor_label()} started a {mode} pipeline for {target_ip}")
    logger.info(f"Pipeline started: job_id={job_id} target={target_ip} auto_remediate={auto_remediate}")
    return jsonify({
        "job_id": job_id,
        "resolved_target": target_obj.to_dict(),
        "auto_remediation": auto_remediate
    }), 200


@app.route('/api/pipeline/status/<job_id>', methods=['GET'])
@access_required(*ALL_ROLES)
@rate_limit
def pipeline_status(job_id):
    status = get_job_status(job_id)
    if not status or not is_owner_visible(status.get("user_id")):
        return jsonify({"error": "Job not found"}), 404
    return jsonify(status), 200


# ============================================================
# FEATURE 8: SWAGGER / API DOCS (simple JSON)
# ============================================================
@app.route('/api/docs')
@access_required(*ALL_ROLES)
def api_docs():
    """Lists every API endpoint, grouped by area, from the live routing table."""
    from api_catalog import build_api_catalog
    catalog = build_api_catalog(app)
    return jsonify({
        "name": "AutoPwn Platform API",
        "auth": "Login session required (an API key is accepted for configured automation only)",
        "endpoint_count": sum(len(items) for items in catalog.values()),
        "endpoints": catalog,
    })


@app.route('/api/risk/<int:scan_id>', methods=['GET'])
@access_required(*ALL_ROLES)
def get_risk_score(scan_id):
    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    try:
        risk_data = compute_scan_risk(scan_id)
    except FileNotFoundError as e:
        return jsonify({"error": str(e)}), 500
    except Exception as e:
        return jsonify({"error": f"Risk computation failed: {str(e)}"}), 500
    return jsonify(risk_data), 200


@app.route('/api/attack-path/<int:scan_id>', methods=['GET'])
@access_required(*ALL_ROLES)
def get_attack_path_json(scan_id):
    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    try:
        graph = build_attack_graph(scan_id)
    except FileNotFoundError as e:
        return jsonify({"error": str(e)}), 500
    except Exception as e:
        return jsonify({"error": f"Attack path generation failed: {str(e)}"}), 500
    return jsonify(graph), 200


@app.route('/api/attack-path/<int:scan_id>/view', methods=['GET'])
@access_required(*ALL_ROLES)
def get_attack_path_html(scan_id):
    denied = scan_access_denied(scan_id)
    if denied:
        return denied
    output_path = f"attack_path_scan_{scan_id}.html"
    try:
        export_attack_graph_html(scan_id, output_path)
    except FileNotFoundError as e:
        return jsonify({"error": str(e)}), 500
    except Exception as e:
        return jsonify({"error": f"Attack path generation failed: {str(e)}"}), 500
    return send_file(output_path)



@app.route("/home")
def landing_page():
    """Serve the public landing page."""
    from flask import send_from_directory
    return send_from_directory("static", "landing.html")


# Public contact / complaint form (landing page)
from contact_mail import contact_bp
app.register_blueprint(contact_bp)

if __name__ == '__main__':
    logger.info("Starting AutoPwn Platform...")
    if not DEBUG_MODE or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        import soc_scheduler
        soc_scheduler.start()
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=DEBUG_MODE)
