"""
Target authorization request system for AutoPwn Platform.
Lets a logged-in user submit a target for scanning authorization
and runs automated ownership verification appropriate to the
target type, then hands the request to the risk scoring and
decision engine for an automated approve/reject/queue outcome.
"""

import re
import ipaddress
from urllib.parse import urlparse

import dns.resolver
import dns.exception
from flask import Blueprint, request, jsonify, session

from auth_system import get_db_connection, generate_verification_token, log_audit_event
from decision_engine import evaluate_request
from rbac import user_access_required, OFFENSIVE_ROLES
from scanner.authorization import is_ip_whitelisted
from host_guard import is_platform_host

targets_bp = Blueprint("targets", __name__)

DOMAIN_REGEX = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")
ACADEMIC_EMAIL_REGEX = re.compile(r"\.(edu(\.[a-z]{2})?|ac\.[a-z]{2})$", re.IGNORECASE)
MAX_PENDING_REQUESTS_PER_USER = 5

VALID_TARGET_TYPES = ("domain", "company_ip", "home_ip", "lab_ip")

TARGET_TYPE_VERIFICATION_METHOD = {
    "domain": "dns_txt",
    "company_ip": "email_domain_match",
    "lab_ip": "edu_email_match",
    "home_ip": "manual_review",
}

HARD_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/8"),
]


def extract_domain(target):
    candidate = target.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    return parsed.hostname or ""


def is_ip_address(target):
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def is_target_blocked(target):
    if is_ip_address(target):
        ip_obj = ipaddress.ip_address(target)
        for network in HARD_BLOCKED_NETWORKS:
            if ip_obj in network:
                return True, f"Target IP falls in a reserved/forbidden range ({network})"

    conn = get_db_connection()
    rows = conn.execute("SELECT pattern, pattern_type, reason FROM target_blocklist").fetchall()
    conn.close()

    for row in rows:
        if row["pattern_type"] == "ip_cidr" and is_ip_address(target):
            try:
                network = ipaddress.ip_network(row["pattern"], strict=False)
                if ipaddress.ip_address(target) in network:
                    return True, row["reason"] or f"Target blocked by policy ({row['pattern']})"
            except ValueError:
                continue
        elif row["pattern_type"] == "domain_suffix":
            domain = extract_domain(target) or target
            if domain.lower().endswith(row["pattern"].lower()):
                return True, row["reason"] or f"Target blocked by policy ({row['pattern']})"

    return False, None


def count_pending_requests(user_id):
    conn = get_db_connection()
    count = conn.execute(
        "SELECT COUNT(*) as c FROM authorization_requests WHERE user_id = ? AND decision = 'pending'",
        (user_id,),
    ).fetchone()["c"]
    conn.close()
    return count


def precheck_request(user_id, target, target_type, company_domain):
    """
    Returns (message, status_code) when a request is pointless or certain to fail, so that obvious
    input mistakes are explained to the user instead of being recorded as rejections (rejections
    lower the trust score and repeated ones pause the account). Returns None when the request may proceed.
    """
    if is_ip_address(target):
        if is_platform_host(target):
            return "This address belongs to the platform host itself and cannot be assessed.", 403
        if is_ip_whitelisted(target):
            return "This address is already authorized, so no request is needed.", 409

    conn = get_db_connection()
    try:
        row = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()
    email = row["email"] if row else ""
    email_domain = email.split("@")[-1].lower()

    if target_type == "lab_ip" and not ACADEMIC_EMAIL_REGEX.search(email):
        return ("Lab IP targets need an academic (.edu) email address. "
                "Use the Home IP target type so that an administrator can review the request."), 400
    if target_type == "company_ip" and company_domain and company_domain != email_domain:
        return (f"The company domain ({company_domain}) does not match your account email domain "
                f"({email_domain}). Use the Home IP target type so that an administrator can review the request."), 400
    return None


@targets_bp.route("/api/targets/request", methods=["POST"])
@user_access_required(*OFFENSIVE_ROLES)
def create_authorization_request():
    data = request.get_json(silent=True) or {}
    user_id = session["user_id"]

    target = (data.get("target") or "").strip()
    target_type = data.get("target_type")
    company_domain = (data.get("company_domain") or "").strip().lower()

    if not target:
        return jsonify({"error": "Target is required"}), 400

    if target_type not in VALID_TARGET_TYPES:
        return jsonify({"error": f"target_type must be one of: {', '.join(VALID_TARGET_TYPES)}"}), 400

    if not (is_ip_address(target) or DOMAIN_REGEX.match(extract_domain(target) or target)):
        return jsonify({"error": "Target must be a valid IP address or domain name"}), 400

    if count_pending_requests(user_id) >= MAX_PENDING_REQUESTS_PER_USER:
        return jsonify({"error": f"You already have {MAX_PENDING_REQUESTS_PER_USER} pending requests. Wait for them to be resolved before submitting more."}), 429

    blocked, block_reason = is_target_blocked(target)
    if blocked:
        log_audit_event("target_request_blocked", user_id=user_id, target=target,
                         decision="auto_rejected", reason=block_reason, decided_by="system")
        return jsonify({"error": f"This target cannot be authorized: {block_reason}"}), 403

    problem = precheck_request(user_id, target, target_type, company_domain)
    if problem:
        message, status = problem
        return jsonify({"error": message}), status

    verification_method = TARGET_TYPE_VERIFICATION_METHOD[target_type]

    conn = get_db_connection()
    cursor = conn.execute(
        "INSERT INTO authorization_requests (user_id, target, target_type, verification_method) VALUES (?, ?, ?, ?)",
        (user_id, target, target_type, verification_method),
    )
    request_id = cursor.lastrowid
    conn.commit()

    response = {
        "request_id": request_id,
        "target": target,
        "target_type": target_type,
        "verification_method": verification_method,
        "verification_status": "unverified",
    }

    if verification_method == "dns_txt":
        domain = extract_domain(target) or target
        token = generate_verification_token(user_id, purpose="domain_ownership", target_ref=target)
        response["instructions"] = {
            "step": f"Add a DNS TXT record for _autopwn-verify.{domain}",
            "record_name": f"_autopwn-verify.{domain}",
            "record_value": token,
            "then_call": f"GET /api/targets/{request_id}/verify-dns"
        }
        conn.close()

    elif verification_method == "email_domain_match":
        if not company_domain:
            conn.close()
            return jsonify({"error": "company_domain is required for target_type 'company_ip'"}), 400

        user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
        user_email_domain = user["email"].split("@")[-1].lower()
        verified = user_email_domain == company_domain
        new_status = "verified" if verified else "failed"

        conn.execute("UPDATE authorization_requests SET verification_status = ? WHERE id = ?", (new_status, request_id))
        conn.commit()
        conn.close()

        response["verification_status"] = new_status
        response["detail"] = (
            f"Your account email domain ({user_email_domain}) matches the claimed company domain."
            if verified else
            f"Your account email domain ({user_email_domain}) does NOT match the claimed company domain ({company_domain}). This request will require manual admin review."
        )
        log_audit_event("target_verification_attempt", user_id=user_id, target=target,
                         decision=new_status, decided_by="system",
                         reason=f"email_domain_match: account={user_email_domain} claimed={company_domain}")

        outcome = evaluate_request(request_id)
        response["risk_score"] = outcome["risk_score"]
        response["decision"] = outcome["decision"]

    elif verification_method == "edu_email_match":
        user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
        verified = bool(ACADEMIC_EMAIL_REGEX.search(user["email"]))
        new_status = "verified" if verified else "failed"

        conn.execute("UPDATE authorization_requests SET verification_status = ? WHERE id = ?", (new_status, request_id))
        conn.commit()
        conn.close()

        response["verification_status"] = new_status
        response["detail"] = (
            "Your account email is from a recognized academic domain."
            if verified else
            "Your account email is not from a recognized academic (.edu) domain. This request will require manual admin review."
        )
        log_audit_event("target_verification_attempt", user_id=user_id, target=target,
                         decision=new_status, decided_by="system", reason=f"edu_email_match on {user['email']}")

        outcome = evaluate_request(request_id)
        response["risk_score"] = outcome["risk_score"]
        response["decision"] = outcome["decision"]

    else:  # manual_review (home_ip)
        conn.close()
        response["detail"] = "Home IP targets cannot be automatically verified and will always require manual admin review."
        log_audit_event("target_request_manual_only", user_id=user_id, target=target,
                         decided_by="system", reason="home_ip target type, no automated verification available")

        outcome = evaluate_request(request_id)
        response["risk_score"] = outcome["risk_score"]
        response["decision"] = outcome["decision"]

    log_audit_event("target_request_created", user_id=user_id, target=target,
                     decided_by="system", reason=f"method={verification_method}")

    return jsonify(response), 201


@targets_bp.route("/api/targets/<int:request_id>/verify-dns", methods=["GET"])
@user_access_required(*OFFENSIVE_ROLES)
def verify_dns_ownership(request_id):
    user_id = session["user_id"]

    conn = get_db_connection()
    req = conn.execute(
        "SELECT * FROM authorization_requests WHERE id = ? AND user_id = ?",
        (request_id, user_id),
    ).fetchone()

    if req is None:
        conn.close()
        return jsonify({"error": "Authorization request not found"}), 404

    if req["verification_method"] != "dns_txt":
        conn.close()
        return jsonify({"error": "This request does not use DNS TXT verification"}), 400

    token_row = conn.execute(
        """
        SELECT token FROM verification_tokens
        WHERE user_id = ? AND purpose = 'domain_ownership' AND target_ref = ?
        ORDER BY id DESC LIMIT 1
        """,
        (user_id, req["target"]),
    ).fetchone()

    if token_row is None:
        conn.close()
        return jsonify({"error": "No verification token found for this request"}), 404

    expected_token = token_row["token"]
    domain = extract_domain(req["target"]) or req["target"]
    record_name = f"_autopwn-verify.{domain}"

    try:
        answers = dns.resolver.resolve(record_name, "TXT", lifetime=10)
        found_values = []
        for answer in answers:
            for txt_string in answer.strings:
                found_values.append(txt_string.decode("utf-8") if isinstance(txt_string, bytes) else txt_string)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout) as exc:
        conn.close()
        return jsonify({"verified": False, "error": f"Could not find TXT record at {record_name}: {type(exc).__name__}"}), 400

    verified = expected_token in found_values
    new_status = "verified" if verified else "failed"

    conn.execute("UPDATE authorization_requests SET verification_status = ? WHERE id = ?", (new_status, request_id))
    conn.commit()
    conn.close()

    log_audit_event("dns_verification_attempt", user_id=user_id, target=req["target"],
                     decision=new_status, decided_by="system", reason=f"Expected token found: {verified}")

    outcome = evaluate_request(request_id)

    if verified:
        return jsonify({
            "verified": True,
            "message": "DNS ownership verified successfully.",
            "risk_score": outcome["risk_score"],
            "decision": outcome["decision"],
        }), 200
    else:
        return jsonify({
            "verified": False,
            "message": f"TXT record found but did not match expected token, or record not yet propagated. Expected record: {record_name} = {expected_token}",
            "risk_score": outcome["risk_score"],
            "decision": outcome["decision"],
        }), 400


@targets_bp.route("/api/targets", methods=["GET"])
@user_access_required(*OFFENSIVE_ROLES)
def list_my_requests():
    user_id = session["user_id"]
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT id, target, target_type, verification_method, verification_status,
               decision, risk_score, created_at, decided_at
        FROM authorization_requests
        WHERE user_id = ?
        ORDER BY created_at DESC
        """,
        (user_id,),
    ).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows]), 200


@targets_bp.route("/api/targets/<int:request_id>", methods=["GET"])
@user_access_required(*OFFENSIVE_ROLES)
def get_my_request(request_id):
    user_id = session["user_id"]
    conn = get_db_connection()
    row = conn.execute(
        "SELECT * FROM authorization_requests WHERE id = ? AND user_id = ?",
        (request_id, user_id),
    ).fetchone()
    conn.close()

    if row is None:
        return jsonify({"error": "Authorization request not found"}), 404

    return jsonify(dict(row)), 200
