"""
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
