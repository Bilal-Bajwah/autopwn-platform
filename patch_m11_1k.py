#!/usr/bin/env python3
"""
Patch m11_1k — FINAL merge for Part 11.1.
Merges scanner/redteam_catalog.py's exact/prefix matching capability into
the root redteam_catalog.py (the real source of truth used by
redteam_guard.py and redteam_db.py), adds the 3 newly-confirmed techniques
(sqli_error_confirm, nosqli_confirm, mass_assignment_confirm), deletes the
duplicate scanner/ copy, and rewrites the test suite to test the ONE
merged file.
"""
import os
import shutil
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
TS = datetime.now().strftime("%Y%m%d-%H%M%S")
BACKUP_DIR = os.path.join(ROOT, "backups", f"m11_1k-{TS}")
os.makedirs(BACKUP_DIR, exist_ok=True)

ROOT_CATALOG = os.path.join(ROOT, "redteam_catalog.py")
SCANNER_CATALOG = os.path.join(ROOT, "scanner", "redteam_catalog.py")
TEST_PATH = os.path.join(ROOT, "test_redteam_catalog.py")

for p in [ROOT_CATALOG, SCANNER_CATALOG, TEST_PATH]:
    if os.path.exists(p):
        shutil.copy2(p, os.path.join(BACKUP_DIR, os.path.basename(p) + ".orig"))
print(f"[backup] -> {BACKUP_DIR}")

# ============================================================== merged catalog
MERGED_CATALOG = '''"""Allow-listed, non-destructive confirmation techniques for Module 11.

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
'''

with open(ROOT_CATALOG, "w", encoding="utf-8") as f:
    f.write(MERGED_CATALOG)
print(f"[write] {ROOT_CATALOG}  (merged, 12 techniques, both API layers)")

# ---------------------------------------------------------------- cleanup duplicate
if os.path.exists(SCANNER_CATALOG):
    os.remove(SCANNER_CATALOG)
    print(f"[delete] {SCANNER_CATALOG}  (duplicate source of truth removed)")

# ============================================================== rewritten tests
MERGED_TEST = '''"""
Tests for the MERGED redteam_catalog.py (root) — both the legacy
keyword API (is_allowed/finding_types_for/all_ids, used by
redteam_guard.py) and the precise exact/prefix matching API
(match_finding/classify_finding/known_techniques, used by the
AI Plan Builder).
"""
import redteam_catalog as rc


# ---------------------------------------------------------------- structure
def test_every_technique_has_both_legacy_and_precise_entries():
    assert set(rc.TECHNIQUES.keys()) == set(rc.FINDING_STRING_RULES.keys())


def test_every_rule_is_valid():
    for technique_id, rules in rc.FINDING_STRING_RULES.items():
        assert isinstance(rules, list) and len(rules) > 0, technique_id
        for match_type, value in rules:
            assert match_type in ("exact", "prefix"), (technique_id, match_type)
            assert isinstance(value, str) and value, (technique_id, value)


def test_all_merged_techniques_are_non_destructive():
    # Part 11.1's whole point: nothing destructive is ever allow-listed.
    for technique_id in rc.TECHNIQUES:
        assert rc.is_allowed(technique_id), f"{technique_id} must be non-destructive"


# ---------------------------------------------------------------- legacy API still works
def test_legacy_is_allowed_unknown_technique():
    assert not rc.is_allowed("does_not_exist")


def test_legacy_finding_types_for():
    assert "sql_injection" in rc.finding_types_for("sqli_boolean_confirm")


def test_legacy_all_ids_count():
    assert len(rc.all_ids()) == 12


# ---------------------------------------------------------------- precise exact matching
def test_sqli_boolean_confirm_exact():
    assert rc.match_finding("sqli_boolean_confirm", "SQL Injection (boolean-blind)")
    assert not rc.match_finding("sqli_boolean_confirm", "SQL Injection (time-blind)")


def test_sqli_timing_confirm_exact():
    assert rc.match_finding("sqli_timing_confirm", "SQL Injection (time-blind)")


def test_sqli_error_confirm_exact():
    assert rc.match_finding("sqli_error_confirm", "SQL Injection (error-based)")


def test_nosqli_confirm_exact():
    assert rc.match_finding("nosqli_confirm", "NoSQL Injection")


def test_cmdi_marker_confirm_exact():
    assert rc.match_finding("cmdi_marker_confirm", "Command Injection (RCE)")
    assert not rc.match_finding("cmdi_marker_confirm", "Command Injection")


def test_ssti_marker_confirm_exact():
    assert rc.match_finding("ssti_marker_confirm", "SSTI (Server-Side Template Injection)")
    assert not rc.match_finding("ssti_marker_confirm", "SSTI")


def test_idor_safe_probe_all_three_variants():
    for s in [
        "Insecure Direct Object Reference (IDOR/BOLA, query param)",
        "Insecure Direct Object Reference (IDOR/BOLA, unauthenticated)",
        "Insecure Direct Object Reference (IDOR/BOLA, path segment)",
    ]:
        assert rc.match_finding("idor_safe_probe", s)
    assert not rc.match_finding("idor_safe_probe", "Insecure Direct Object Reference (other)")


def test_ssrf_safe_target_confirm_all_four_variants():
    for s in [
        "Server-Side Request Forgery (content-based, GET)",
        "Server-Side Request Forgery (content-based, JSON body)",
        "Server-Side Request Forgery (blind, timing-based)",
        "Server-Side Request Forgery (X-Forwarded-Host trusted)",
    ]:
        assert rc.match_finding("ssrf_safe_target_confirm", s)


def test_jwt_alg_none_confirm_exact_uses_equals_not_colon():
    assert rc.match_finding("jwt_alg_none_confirm", "JWT alg=none accepted")
    assert not rc.match_finding("jwt_alg_none_confirm", "JWT alg:none accepted")


# ---------------------------------------------------------------- precise prefix matching
def test_version_banner_confirm_prefix_any_cve():
    assert rc.match_finding("version_banner_confirm", "Outdated PHP version (CVE-2026-109618)")
    assert not rc.match_finding("version_banner_confirm", "Outdated Apache version (CVE-xxxx)")


def test_mass_assignment_confirm_prefix_any_method():
    assert rc.match_finding("mass_assignment_confirm", "Mass Assignment (PUT)")
    assert rc.match_finding("mass_assignment_confirm", "Mass Assignment (PATCH)")
    assert not rc.match_finding("mass_assignment_confirm", "Something about Mass Assignment")


def test_exposed_file_head_confirm_prefix_and_cicd_exact():
    assert rc.match_finding("exposed_file_head_confirm", "Sensitive file exposed: /etc/passwd")
    assert rc.match_finding("exposed_file_head_confirm", "CI/CD Pipeline Configuration Exposed")
    assert not rc.match_finding("exposed_file_head_confirm", "Something else exposed: x")


# ---------------------------------------------------------------- negatives / classify
def test_unknown_technique_never_matches():
    assert not rc.match_finding("does_not_exist_confirm", "SQL Injection (boolean-blind)")


def test_unmapped_finding_matches_nothing():
    assert rc.classify_finding("Some Totally Unrelated Finding Type") == []


def test_classify_finding_returns_matching_techniques():
    assert rc.classify_finding("SQL Injection (time-blind)") == ["sqli_timing_confirm"]


def test_known_techniques_matches_rules_keys():
    assert set(rc.known_techniques()) == set(rc.FINDING_STRING_RULES.keys())


# --------------------------------------------------------------------------
# Standalone runner so `python3 test_redteam_catalog.py` (as used by
# run_tests.sh) prints a RESULT line, matching every other suite.
# --------------------------------------------------------------------------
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

with open(TEST_PATH, "w", encoding="utf-8") as f:
    f.write(MERGED_TEST)
print(f"[write] {TEST_PATH}  (22 tests, merged API)")

print()
print("Patch m11_1k complete. Ab ye chalao:")
print("  python3 test_redteam_catalog.py")
print("  python3 test_redteam_foundation.py")
print("  bash run_tests.sh 2>&1 | tail -6")
