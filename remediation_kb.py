"""Remediation knowledge base for AutoPwn Platform findings.

Each entry maps a finding type (the exact string produced by the scanner's
_finding() helper) to structured, actionable remediation guidance:
what the issue is, why it matters, how to fix it, ready-to-use
configuration snippets, how to verify the fix, and effort/priority.
"""

REQUIRED_FIELDS = ("summary", "impact", "steps", "snippets", "verify",
                   "effort", "priority", "references")
EFFORT_LEVELS = ("low", "medium", "high")
PRIORITY_LEVELS = ("critical", "high", "medium", "low")

REMEDIATION_KB = {
    "Cache Deception": {
        "summary": "An authenticated page can be cached publicly when a fake static extension is appended to its URL.",
        "impact": "Private user data (profile, account, tokens) may be served to any unauthenticated visitor from the shared cache.",
        "steps": [
            "Send Cache-Control: no-store, private on every authenticated or user-specific response.",
            "Return 404 for unknown path suffixes instead of serving the parent page.",
            "Configure the CDN/proxy to cache by Content-Type and explicit path rules, never by file extension alone.",
        ],
        "snippets": {
            "nginx": 'location ~ ^/(profile|account|dashboard|settings)/ {\n    add_header Cache-Control "no-store, private" always;\n}',
            "apache": '<LocationMatch "^/(profile|account|dashboard|settings)">\n    Header always set Cache-Control "no-store, private"\n</LocationMatch>',
            "flask": '@app.after_request\ndef no_cache_private(resp):\n    if request.path.startswith(("/profile", "/account", "/dashboard", "/settings")):\n        resp.headers["Cache-Control"] = "no-store, private"\n    return resp',
        },
        "verify": "Re-run the Cache Deception check; GET /profile/nonexistent.css must return 404 or carry Cache-Control: no-store.",
        "effort": "low", "priority": "high",
        "references": ["CWE-524", "OWASP Web Cache Deception"],
    },
    "Clickjacking": {
        "summary": "The page can be embedded in a frame on another site because no frame-protection header is sent.",
        "impact": "An attacker can overlay the page with a decoy and trick users into clicking sensitive actions.",
        "steps": [
            "Send Content-Security-Policy: frame-ancestors 'none' (or 'self' if framing is needed).",
            "Also send X-Frame-Options: DENY for older browsers.",
            "Apply the header globally at the web server, not per page.",
        ],
        "snippets": {
            "apache": 'Header always set X-Frame-Options "DENY"\nHeader always set Content-Security-Policy "frame-ancestors \'none\'"',
            "nginx": 'add_header X-Frame-Options "DENY" always;\nadd_header Content-Security-Policy "frame-ancestors \'none\'" always;',
            "flask": '@app.after_request\ndef frame_protection(resp):\n    resp.headers["X-Frame-Options"] = "DENY"\n    resp.headers["Content-Security-Policy"] = "frame-ancestors \'none\'"\n    return resp',
        },
        "verify": "curl -sI <url> must show X-Frame-Options and/or frame-ancestors; re-run the Clickjacking check.",
        "effort": "low", "priority": "medium",
        "references": ["CWE-1021", "OWASP Clickjacking Defense Cheat Sheet"],
    },
    "API Versioning Exposure": {
        "summary": "Older API versions (for example /api/v1/) remain reachable alongside the current one.",
        "impact": "Old versions often lack newer authentication, validation and rate limits, giving attackers a weaker path to the same data.",
        "steps": [
            "Inventory every deployed API version and its owner.",
            "Retire unused versions: return 410 Gone or remove the routes.",
            "For versions that must stay, enforce the same authentication, authorization and rate limiting as the current version.",
        ],
        "snippets": {
            "nginx": 'location ~ ^/api/v1(/|$) {\n    return 410;\n}',
            "apache": 'RedirectMatch gone "^/api/v1(/|$)"',
        },
        "verify": "Request the old version path; it must return 410/404 or require authentication.",
        "effort": "medium", "priority": "medium",
        "references": ["OWASP API9:2023 Improper Inventory Management"],
    },
    "Cloud Storage Misconfiguration": {
        "summary": "A cloud storage bucket/container associated with the target allows public listing or access.",
        "impact": "Sensitive files (backups, logs, user uploads, secrets) can be read or enumerated by anyone.",
        "steps": [
            "Enable account-level public access blocking on the storage service.",
            "Remove public ACLs and policies that grant access to everyone.",
            "Use pre-signed, expiring URLs for any content that must be shared.",
            "Enable access logging and review what was exposed.",
        ],
        "snippets": {
            "aws-cli": 'aws s3api put-public-access-block --bucket BUCKET_NAME \\\n  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true',
            "azure-cli": 'az storage container set-permission --name CONTAINER --account-name ACCOUNT --public-access off',
        },
        "verify": "Anonymous GET/list on the bucket URL must return 403/AccessDenied; re-run the Cloud Storage check.",
        "effort": "low", "priority": "high",
        "references": ["CWE-732", "CIS Cloud Foundations Benchmark"],
    },
    "DNS Zone Transfer": {
        "summary": "The DNS server answers full zone transfer (AXFR) requests from arbitrary hosts.",
        "impact": "Attackers obtain a complete map of subdomains and internal hosts, speeding up targeted attacks.",
        "steps": [
            "Restrict AXFR/IXFR to the IP addresses of authorized secondary servers only.",
            "Protect legitimate transfers with TSIG keys.",
            "Review the zone for records that should not be public.",
        ],
        "snippets": {
            "bind": 'zone "example.com" {\n    type master;\n    file "db.example.com";\n    allow-transfer { 203.0.113.10; };  # secondary only\n};',
        },
        "verify": "dig AXFR example.com @ns must return 'Transfer failed' from an unauthorized host.",
        "effort": "low", "priority": "medium",
        "references": ["CWE-200", "NIST SP 800-81-2"],
    },
    "Container/Docker Misconfiguration": {
        "summary": "A container runtime interface (such as the Docker remote API) is exposed or configured with weak defaults.",
        "impact": "An exposed Docker API gives full control of the host: start privileged containers, read secrets, pivot into the network.",
        "steps": [
            "Never expose the Docker API on TCP without TLS client authentication; prefer the local unix socket.",
            "Firewall ports 2375/2376 from untrusted networks.",
            "Avoid privileged containers and run workloads as non-root.",
            "Change all default credentials on container management UIs.",
        ],
        "snippets": {
            "docker-daemon": '/etc/docker/daemon.json:\n{\n  "hosts": ["unix:///var/run/docker.sock"]\n}',
            "ufw": 'ufw deny 2375/tcp\nufw deny 2376/tcp',
        },
        "verify": "curl http://HOST:2375/version must fail to connect; re-run the Docker check.",
        "effort": "medium", "priority": "critical",
        "references": ["CWE-306", "CIS Docker Benchmark"],
    },
    "Workflow Step-Skip Abuse": {
        "summary": "A later step of a multi-step process (for example order confirmation) is reachable without completing earlier steps.",
        "impact": "Attackers can skip payment, verification or approval steps and obtain the outcome illegitimately.",
        "steps": [
            "Track workflow state on the server, bound to the user session.",
            "Before executing each step, verify that all required previous steps are marked complete.",
            "Reject out-of-order requests with 403/409 and log them.",
        ],
        "snippets": {
            "flask": 'def require_step(session, needed):\n    if session.get("completed_steps", []) != needed:\n        abort(409)\n\n@app.route("/checkout/confirm", methods=["POST"])\ndef confirm():\n    require_step(session, ["cart", "address", "payment"])\n    ...',
        },
        "verify": "Request the final step directly in a fresh session; it must be rejected.",
        "effort": "medium", "priority": "high",
        "references": ["CWE-841", "OWASP Business Logic Abuse"],
    },
    "Price/Quantity Manipulation": {
        "summary": "The server accepts client-supplied price or quantity values (negative, zero or altered) without validation.",
        "impact": "Attackers can buy at manipulated prices, obtain credits through negative quantities, or break accounting.",
        "steps": [
            "Never trust prices sent by the client; look up the price server-side by item ID.",
            "Validate quantity as an integer within a sensible minimum and maximum.",
            "Recalculate totals on the server before charging.",
        ],
        "snippets": {
            "flask": 'item = Item.query.get_or_404(data["item_id"])\nqty = int(data["quantity"])\nif not 1 <= qty <= 100:\n    abort(400)\ntotal = item.price * qty   # server-side price only',
        },
        "verify": "Submit a negative price/quantity; the request must be rejected with 400.",
        "effort": "low", "priority": "high",
        "references": ["CWE-472", "CWE-20"],
    },
    "Prompt Injection": {
        "summary": "An LLM-backed endpoint follows instructions embedded in user input, overriding its intended behaviour.",
        "impact": "System prompt leakage, policy bypass, or misuse of any tools/data the model can access.",
        "steps": [
            "Keep system instructions and untrusted user content in separate message roles.",
            "Give the model least privilege: no direct access to sensitive data or actions.",
            "Do not place secrets in the system prompt.",
            "Require human approval for consequential actions triggered by model output.",
        ],
        "snippets": {
            "python": 'messages = [\n    {"role": "system", "content": SYSTEM_POLICY},\n    {"role": "user", "content": user_text},  # never concatenated into system text\n]',
        },
        "verify": "Re-run the Prompt Injection check; the endpoint must not reveal instructions or follow override attempts.",
        "effort": "medium", "priority": "high",
        "references": ["OWASP LLM01 Prompt Injection"],
    },
    "LLM Output Injection Surface": {
        "summary": "Model output is rendered or acted on without treating it as untrusted content.",
        "impact": "Injected output can cause XSS, link/image exfiltration, or unsafe downstream commands.",
        "steps": [
            "Treat all model output as untrusted input.",
            "HTML-encode output before rendering; strip active content and remote images.",
            "Validate structured output against a strict schema before using it.",
            "Apply a restrictive Content-Security-Policy on pages that render model output.",
        ],
        "snippets": {
            "python": 'import html\nsafe = html.escape(model_output)\nresp.headers["Content-Security-Policy"] = "default-src \'self\'"',
        },
        "verify": "Feed output containing <script> or markdown images; it must render as inert text.",
        "effort": "low", "priority": "medium",
        "references": ["OWASP LLM05 Improper Output Handling", "CWE-79"],
    },
}


import re as _re  # noqa: E402
from remediation_kb_ext import EXTRA_ENTRIES, ALIASES  # noqa: E402

REMEDIATION_KB.update(EXTRA_ENTRIES)
from remediation_kb_tools import TOOL_ENTRIES  # noqa: E402
REMEDIATION_KB.update(TOOL_ENTRIES)
_LOWER = {k.lower(): v for k, v in REMEDIATION_KB.items()}
_ALIAS_LOWER = {k.lower(): v.lower() for k, v in ALIASES.items()}


def get_remediation(finding_type):
    """Return the remediation entry for a finding type, or None.

    Lookup order: exact (case-insensitive), explicit alias, then the type name
    with a trailing parenthetical removed (so 'SQL Injection (time-blind)'
    resolves to 'SQL Injection'). No generic text is invented, so a gap
    stays visible to callers and tests.
    """
    if not finding_type:
        return None
    key = str(finding_type).strip().lower()
    if key in _LOWER:
        return _LOWER[key]
    if key in _ALIAS_LOWER:
        return _LOWER.get(_ALIAS_LOWER[key])
    base = _re.sub(r"\s*\(.*\)\s*$", "", key).strip()
    if base in _LOWER:
        return _LOWER[base]
    return _LOWER.get(base.split(":", 1)[0].strip())


def missing_types(finding_types):
    """Return the finding types that have no remediation entry."""
    return sorted(t for t in finding_types if get_remediation(t) is None)
