import logging
from flask import Flask, jsonify, request
from config import FLASK_HOST, FLASK_PORT, DEBUG_MODE
from database import init_db, get_all_scans, get_scan_details
from scanner.authorization import (
    add_whitelisted_target,
    get_whitelisted_targets,
    is_ip_whitelisted
)
from scanner.recon_pipeline import run_recon
from exploitation_engine import run_all_exploits
from report_generator import generate_technical_report, generate_executive_report
from pipeline import start_pipeline, get_job_status
from flask import render_template
from flask import send_file

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

app = Flask(__name__)
init_db()


@app.route('/')
def home():
    return "AutoPwn Risk Platform - Server is running!"


@app.route('/api/health')
def health_check():
    return jsonify({"status": "ok", "message": "AutoPwn backend is running"})


@app.route('/api/scans', methods=['GET'])
def list_scans():
    return jsonify(get_all_scans())


@app.route('/api/scans/<int:scan_id>', methods=['GET'])
def get_scan(scan_id):
    details = get_scan_details(scan_id)
    if not details:
        return jsonify({"error": f"Scan #{scan_id} not found"}), 404
    return jsonify(details)


# ---------- Chapter 2: Authorization & Scope Control ----------

@app.route('/api/whitelist', methods=['GET'])
def list_whitelist():
    return jsonify(get_whitelisted_targets())


@app.route('/api/whitelist', methods=['POST'])
def add_to_whitelist():
    data = request.get_json()
    ip_or_cidr = data.get("ip_or_cidr")
    note = data.get("note", "")

    if not ip_or_cidr:
        return jsonify({"error": "ip_or_cidr is required"}), 400

    success = add_whitelisted_target(ip_or_cidr, note)
    if success:
        return jsonify({"message": f"{ip_or_cidr} added to whitelist"}), 201
    return jsonify({"error": "Failed to add (maybe duplicate?)"}), 400


def _check_authorization(target_ip, authorization_confirmed):
    """Shared internal check used by /api/authorize and /api/scan."""
    if not authorization_confirmed:
        return False, "Authorization not confirmed by user"
    if not is_ip_whitelisted(target_ip):
        return False, f"{target_ip} is not in the whitelisted range"
    return True, "Authorized"


@app.route('/api/authorize', methods=['POST'])
def check_authorization():
    data = request.get_json()
    target_ip = data.get("target_ip")
    authorized_flag = data.get("authorization_confirmed", False)

    if not target_ip:
        return jsonify({"error": "target_ip is required"}), 400

    ok, reason = _check_authorization(target_ip, authorized_flag)
    if not ok:
        return jsonify({"authorized": False, "reason": reason}), 403
    return jsonify({"authorized": True, "message": reason}), 200


# ---------- Chapter 3: Reconnaissance Engine ----------

@app.route('/api/scan', methods=['POST'])
def start_scan():
    """
    Full recon endpoint. Enforces authorization BEFORE running anything.
    Expects JSON: { "target_ip": "192.168.195.130", "authorization_confirmed": true }
    """
    data = request.get_json()
    target_ip = data.get("target_ip")
    authorized_flag = data.get("authorization_confirmed", False)

    if not target_ip:
        return jsonify({"error": "target_ip is required"}), 400

    ok, reason = _check_authorization(target_ip, authorized_flag)
    if not ok:
        return jsonify({"authorized": False, "reason": reason}), 403

    try:
        scan_id = run_recon(target_ip)
    except Exception as e:
        return jsonify({"error": f"Scan failed: {str(e)}"}), 500

    return jsonify({
        "authorized": True,
        "scan_id": scan_id,
        "message": f"Recon completed for {target_ip}"
    }), 200



# ---------- Chapter 5: Exploitation Engine ----------

@app.route('/api/exploit', methods=['POST'])
def exploit_scan():
    """
    Runs exploitation for an already-completed scan.
    Expects JSON: { "scan_id": 2, "target_ip": "192.168.195.130", "authorization_confirmed": true }
    """
    data = request.get_json()
    scan_id = data.get("scan_id")
    target_ip = data.get("target_ip")
    authorized_flag = data.get("authorization_confirmed", False)

    if not scan_id or not target_ip:
        return jsonify({"error": "scan_id and target_ip are required"}), 400

    ok, reason = _check_authorization(target_ip, authorized_flag)
    if not ok:
        return jsonify({"authorized": False, "reason": reason}), 403

    try:
        results = run_all_exploits(scan_id, target_ip)
    except Exception as e:
        return jsonify({"error": f"Exploitation failed: {str(e)}"}), 500

    return jsonify({
        "authorized": True,
        "scan_id": scan_id,
        "results": results
    }), 200


# ---------- Chapter 6: Dual Report Generator ----------

@app.route('/api/report/<int:scan_id>', methods=['GET'])
def get_report(scan_id):
    report_type = request.args.get('type', 'technical')
    try:
        if report_type == 'executive':
            filepath = generate_executive_report(scan_id)
        else:
            filepath = generate_technical_report(scan_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 404
    except Exception as e:
        return jsonify({"error": f"Report generation failed: {str(e)}"}), 500

    return send_file(filepath, as_attachment=True)



# ---------- Chapter 7: Web Dashboard ----------

@app.route('/dashboard')
def dashboard():
    return render_template('index.html')


@app.route('/api/pipeline/start', methods=['POST'])
def pipeline_start():
    data = request.get_json()
    target_ip = data.get("target_ip")
    authorized_flag = data.get("authorization_confirmed", False)

    if not target_ip:
        return jsonify({"error": "target_ip is required"}), 400

    ok, reason = _check_authorization(target_ip, authorized_flag)
    if not ok:
        return jsonify({"authorized": False, "reason": reason}), 403

    job_id = start_pipeline(target_ip)
    return jsonify({"job_id": job_id}), 200


@app.route('/api/pipeline/status/<job_id>', methods=['GET'])
def pipeline_status(job_id):
    status = get_job_status(job_id)
    if not status:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(status), 200


if __name__ == '__main__':
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=DEBUG_MODE)
