"""Allow-listed, non-destructive confirmation techniques for Module 11.

Every technique here only gathers evidence that a vulnerability is real
(a safe marker reflected back, a timing difference, a version string).
None of them take control of a host, modify data, or use a real exploit
module. This file is the single source of truth for what the AI is
allowed to run; anything not listed here cannot be executed.

Two layers of matching are provided:

1. Legacy keyword API (is_allowed, finding_types_for, all_ids) — used by
   redteam_guard.py's safety gate. UNCHANGED behavior from the original
   Module 11.1 foundation; kept so the guard never has to change.

2. Precise exact/prefix string matching (match_finding, classify_finding,
   known_techniques) — used by the AI Plan Builder to map a real scanner
   finding (from scanner/webvuln_scan.py) to a technique with zero
   ambiguity. This is the ONLY layer that should be used for anything
   that decides what the AI actually runs against a live target.
"""

# id: (name, category, maps_to_finding_types, destructive)
TECHNIQUES = {
    "sqli_boolean_confirm": (
        "Boolean-based SQL injection confirmation",
        "injection",
        ["sql_injection", "possible_sql_injection"],
        False,
    ),
    "sqli_timing_confirm": (
        "Timing-based SQL injection confirmation",
        "injection",
        ["sql_injection", "possible_sql_injection"],
        False,
    ),
    "sqli_error_confirm": (
        "Error-based SQL injection confirmation",
        "injection",
        ["sql_injection", "possible_sql_injection"],
        False,
    ),
    "nosqli_confirm": (
        "NoSQL injection confirmation",
        "injection",
        ["nosql_injection", "possible_nosql_injection"],
        False,
    ),
    "cmdi_marker_confirm": (
        "Command injection confirmation via safe echo marker",
        "injection",
        ["command_injection", "possible_command_injection"],
        False,
    ),
    "ssti_marker_confirm": (
        "SSTI confirmation via arithmetic marker ({{7*7}})",
        "injection",
        ["ssti", "possible_ssti"],
        False,
    ),
    "idor_safe_probe": (
        "IDOR confirmation using the tester's own second account only",
        "access_control",
        ["idor", "broken_object_level_auth"],
        False,
    ),
    "ssrf_safe_target_confirm": (
        "SSRF confirmation against a safe, non-sensitive internal probe URL",
        "access_control",
        ["ssrf", "possible_ssrf"],
        False,
    ),
    "mass_assignment_confirm": (
        "Mass assignment confirmation via a harmless extra field echoed back",
        "access_control",
        ["mass_assignment"],
        False,
    ),
    "jwt_alg_none_confirm": (
        "JWT alg=none acceptance confirmation (token is never reused elsewhere)",
        "authentication",
        ["jwt_weak_secret", "jwt_misconfiguration"],
        False,
    ),
    "exposed_file_head_confirm": (
        "Exposed .git/.env confirmation by reading byte-length only, not content",
        "misconfiguration",
        ["exposed_dotenv", "exposed_git"],
        False,
    ),
    "version_banner_confirm": (
        "Vulnerable version confirmation by re-reading the service banner",
        "supply_chain",
        ["php_cve", "outdated_server_banner"],
        False,
    ),
}


def is_allowed(technique_id):
    """True only for a technique that exists here and is explicitly non-destructive."""
    entry = TECHNIQUES.get(technique_id)
    return bool(entry) and entry[3] is False


def finding_types_for(technique_id):
    entry = TECHNIQUES.get(technique_id)
    return entry[2] if entry else []


def all_ids():
    return sorted(TECHNIQUES.keys())


# ============================================================== precise matching
# match_type is one of: "exact", "prefix". A technique matches a finding if
# ANY of its rules match. f-string-based findings (embed a CVE id, HTTP
# method, etc., so are never identical twice) use "prefix" instead of exact.
FINDING_STRING_RULES: dict[str, list[tuple[str, str]]] = {
    "sqli_boolean_confirm": [
        ("exact", "SQL Injection (boolean-blind)"),
    ],
    "sqli_timing_confirm": [
        ("exact", "SQL Injection (time-blind)"),
    ],
    "sqli_error_confirm": [
        ("exact", "SQL Injection (error-based)"),
    ],
    "nosqli_confirm": [
        ("exact", "NoSQL Injection"),
    ],
    "cmdi_marker_confirm": [
        ("exact", "Command Injection (RCE)"),
    ],
    "ssti_marker_confirm": [
        ("exact", "SSTI (Server-Side Template Injection)"),
    ],
    "idor_safe_probe": [
        ("exact", "Insecure Direct Object Reference (IDOR/BOLA, query param)"),
        ("exact", "Insecure Direct Object Reference (IDOR/BOLA, unauthenticated)"),
        ("exact", "Insecure Direct Object Reference (IDOR/BOLA, path segment)"),
    ],
    "ssrf_safe_target_confirm": [
        ("exact", "Server-Side Request Forgery (content-based, GET)"),
        ("exact", "Server-Side Request Forgery (content-based, JSON body)"),
        ("exact", "Server-Side Request Forgery (blind, timing-based)"),
        ("exact", "Server-Side Request Forgery (X-Forwarded-Host trusted)"),
    ],
    "mass_assignment_confirm": [
        ("prefix", "Mass Assignment"),
    ],
    "jwt_alg_none_confirm": [
        ("exact", "JWT alg=none accepted"),
    ],
    "exposed_file_head_confirm": [
        ("prefix", "Sensitive file exposed:"),
        ("exact", "CI/CD Pipeline Configuration Exposed"),
    ],
    "version_banner_confirm": [
        ("prefix", "Outdated PHP version"),
    ],
}

# Sanity: every key in FINDING_STRING_RULES must also exist in TECHNIQUES,
# and vice versa, or the two layers have silently drifted apart.
assert set(FINDING_STRING_RULES.keys()) == set(TECHNIQUES.keys()), (
    "FINDING_STRING_RULES and TECHNIQUES must cover exactly the same technique ids"
)


def match_finding(technique_id: str, finding_type: str) -> bool:
    """Return True if finding_type satisfies ANY rule of `technique_id`."""
    rules = FINDING_STRING_RULES.get(technique_id)
    if not rules:
        return False
    for match_type, value in rules:
        if match_type == "exact" and finding_type == value:
            return True
        if match_type == "prefix" and finding_type.startswith(value):
            return True
    return False


def classify_finding(finding_type: str) -> list:
    """Return every catalog technique that this finding_type satisfies."""
    return [
        technique_id
        for technique_id in FINDING_STRING_RULES
        if match_finding(technique_id, finding_type)
    ]


def known_techniques() -> list:
    """All techniques currently mapped (confirmed, matchable)."""
    return list(FINDING_STRING_RULES.keys())
