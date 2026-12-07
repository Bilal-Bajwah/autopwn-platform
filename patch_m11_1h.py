#!/usr/bin/env python3
"""
Patch m11_1h — redteam_catalog.py: final technique -> scanner-string mapping
with an exact/prefix matching function, plus its test suite.

Run from ~/autopwn-platform :
    python3 patch_m11_1h.py
"""
import os
import shutil
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
TS = datetime.now().strftime("%Y%m%d-%H%M%S")
BACKUP_DIR = os.path.join(ROOT, "backups", f"m11_1h-{TS}")
os.makedirs(BACKUP_DIR, exist_ok=True)


def backup_if_exists(path):
    full = os.path.join(ROOT, path)
    if os.path.exists(full):
        dst = os.path.join(BACKUP_DIR, os.path.basename(path))
        shutil.copy2(full, dst)
        print(f"[backup] {path} -> {dst}")


CATALOG_PATH = os.path.join(ROOT, "scanner", "redteam_catalog.py")
TEST_PATH = os.path.join(ROOT, "tests", "test_redteam_catalog.py")

backup_if_exists("scanner/redteam_catalog.py")
backup_if_exists("tests/test_redteam_catalog.py")

CATALOG_SOURCE = '''"""
redteam_catalog.py

Maps high-level "redteam techniques" (safe, non-destructive confirmation
probes used by the AI Plan Builder / redteam catalog) to the exact scanner
finding-type strings produced by scanner/webvuln_scan.py.

Each technique maps to a list of (match_type, value) rules:
    - ("exact", "<string>")   -> finding_type must equal <string> exactly
    - ("prefix", "<string>")  -> finding_type must start with <string>

A technique matches a finding if ANY of its rules match. This lets one
technique cover several scanner strings (e.g. IDOR has 3 sub-variants) and
also lets f-string-based findings (which embed a CVE id, HTTP method, etc.
and are therefore never identical twice) be matched by prefix instead of
exact text.

STATUS NOTE (m11_1h): three techniques below are still placeholders pending
exact scanner string confirmation:
    - cmdi_marker_confirm        (test_cmdi exists; exact string not yet pulled)
    - jwt_alg_none_confirm       (real function is check_jwt, not check_jwt_alg_none)
    - exposed_file_head_confirm  (real function is check_sensitive_files;
                                   "Sensitive file exposed:" prefix not yet
                                   confirmed verbatim)
These are marked TODO_UNCONFIRMED below and are intentionally excluded from
REDTEAM_CATALOG until confirmed, so that match_finding() never silently
matches on a guessed string. A follow-up micro-patch will fill them in.
"""

from __future__ import annotations

# match_type is one of: "exact", "prefix"
REDTEAM_CATALOG: dict[str, list[tuple[str, str]]] = {
    # --- SQL / NoSQL injection -------------------------------------------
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

    # --- SSTI --------------------------------------------------------------
    "ssti_marker_confirm": [
        ("exact", "SSTI (Server-Side Template Injection)"),
    ],

    # --- IDOR / BOLA (3 sub-variants, all exact) ----------------------------
    "idor_safe_probe": [
        ("exact", "Insecure Direct Object Reference (IDOR/BOLA, query param)"),
        ("exact", "Insecure Direct Object Reference (IDOR/BOLA, unauthenticated)"),
        ("exact", "Insecure Direct Object Reference (IDOR/BOLA, path segment)"),
    ],

    # --- SSRF (4 sub-variants, all exact) -----------------------------------
    "ssrf_safe_target_confirm": [
        ("exact", "Server-Side Request Forgery (content-based, GET)"),
        ("exact", "Server-Side Request Forgery (content-based, JSON body)"),
        ("exact", "Server-Side Request Forgery (blind, timing-based)"),
        ("exact", "Server-Side Request Forgery (X-Forwarded-Host trusted)"),
    ],

    # --- Supply-chain / exposure --------------------------------------------
    "version_banner_confirm": [
        ("prefix", "Outdated PHP version"),
    ],
    "mass_assignment_confirm": [
        ("prefix", "Mass Assignment"),
    ],

    # --- cmdi_marker_confirm, jwt_alg_none_confirm, exposed_file_head_confirm:
    #     intentionally NOT included yet — see STATUS NOTE above.
}

# Separately tracked so code/tests can tell "known but unconfirmed" apart
# from "doesn't exist at all".
TODO_UNCONFIRMED_TECHNIQUES = [
    "cmdi_marker_confirm",
    "jwt_alg_none_confirm",
    "exposed_file_head_confirm",
]


def match_finding(technique: str, finding_type: str) -> bool:
    """Return True if finding_type satisfies ANY rule of `technique`."""
    rules = REDTEAM_CATALOG.get(technique)
    if not rules:
        return False
    for match_type, value in rules:
        if match_type == "exact" and finding_type == value:
            return True
        if match_type == "prefix" and finding_type.startswith(value):
            return True
    return False


def classify_finding(finding_type: str) -> list[str]:
    """Return every catalog technique that this finding_type satisfies."""
    return [
        technique
        for technique in REDTEAM_CATALOG
        if match_finding(technique, finding_type)
    ]


def known_techniques() -> list[str]:
    """All techniques currently mapped (confirmed, matchable)."""
    return list(REDTEAM_CATALOG.keys())
'''

with open(CATALOG_PATH, "w", encoding="utf-8") as f:
    f.write(CATALOG_SOURCE)
print(f"[write] {CATALOG_PATH}")

TEST_SOURCE = '''"""
Tests for scanner/redteam_catalog.py — exact and prefix matching.
"""
from scanner.redteam_catalog import (
    REDTEAM_CATALOG,
    TODO_UNCONFIRMED_TECHNIQUES,
    match_finding,
    classify_finding,
    known_techniques,
)


# ---------------------------------------------------------------- structure
def test_every_entry_has_valid_rules():
    for technique, rules in REDTEAM_CATALOG.items():
        assert isinstance(rules, list) and len(rules) > 0, technique
        for match_type, value in rules:
            assert match_type in ("exact", "prefix"), (technique, match_type)
            assert isinstance(value, str) and value, (technique, value)


def test_unconfirmed_techniques_are_not_in_catalog_yet():
    for technique in TODO_UNCONFIRMED_TECHNIQUES:
        assert technique not in REDTEAM_CATALOG


# ---------------------------------------------------------------- exact
def test_sqli_boolean_confirm_exact():
    assert match_finding("sqli_boolean_confirm", "SQL Injection (boolean-blind)")
    assert not match_finding("sqli_boolean_confirm", "SQL Injection (time-blind)")


def test_sqli_timing_confirm_exact():
    assert match_finding("sqli_timing_confirm", "SQL Injection (time-blind)")


def test_sqli_error_confirm_exact():
    assert match_finding("sqli_error_confirm", "SQL Injection (error-based)")


def test_nosqli_confirm_exact():
    assert match_finding("nosqli_confirm", "NoSQL Injection")


def test_ssti_marker_confirm_exact():
    assert match_finding("ssti_marker_confirm", "SSTI (Server-Side Template Injection)")
    assert not match_finding("ssti_marker_confirm", "SSTI")


def test_idor_safe_probe_all_three_variants():
    for s in [
        "Insecure Direct Object Reference (IDOR/BOLA, query param)",
        "Insecure Direct Object Reference (IDOR/BOLA, unauthenticated)",
        "Insecure Direct Object Reference (IDOR/BOLA, path segment)",
    ]:
        assert match_finding("idor_safe_probe", s)
    assert not match_finding("idor_safe_probe", "Insecure Direct Object Reference (other)")


def test_ssrf_safe_target_confirm_all_four_variants():
    for s in [
        "Server-Side Request Forgery (content-based, GET)",
        "Server-Side Request Forgery (content-based, JSON body)",
        "Server-Side Request Forgery (blind, timing-based)",
        "Server-Side Request Forgery (X-Forwarded-Host trusted)",
    ]:
        assert match_finding("ssrf_safe_target_confirm", s)


# ---------------------------------------------------------------- prefix
def test_version_banner_confirm_prefix_any_cve():
    assert match_finding("version_banner_confirm", "Outdated PHP version (CVE-2026-109618)")
    assert match_finding("version_banner_confirm", "Outdated PHP version (CVE-9999-00000)")
    assert not match_finding("version_banner_confirm", "Outdated Apache version (CVE-xxxx)")


def test_mass_assignment_confirm_prefix_any_method():
    assert match_finding("mass_assignment_confirm", "Mass Assignment (PUT)")
    assert match_finding("mass_assignment_confirm", "Mass Assignment (PATCH)")
    assert not match_finding("mass_assignment_confirm", "Mass Assignment-like thing")


# ---------------------------------------------------------------- negatives
def test_unknown_technique_never_matches():
    assert not match_finding("does_not_exist_confirm", "SQL Injection (boolean-blind)")


def test_unmapped_finding_matches_nothing():
    assert classify_finding("Some Totally Unrelated Finding Type") == []


# ---------------------------------------------------------------- classify
def test_classify_finding_returns_matching_techniques():
    result = classify_finding("SQL Injection (time-blind)")
    assert result == ["sqli_timing_confirm"]


def test_known_techniques_matches_catalog_keys():
    assert set(known_techniques()) == set(REDTEAM_CATALOG.keys())
'''

os.makedirs(os.path.dirname(TEST_PATH), exist_ok=True)
with open(TEST_PATH, "w", encoding="utf-8") as f:
    f.write(TEST_SOURCE)
print(f"[write] {TEST_PATH}")

print()
print("Done. Ab ye run karo:")
print("  python3 -m pytest tests/test_redteam_catalog.py -v")
print()
print("Agar 'ModuleNotFoundError: scanner' aaye to project root se chalao")
print("(pytest.ini / conftest.py project root mein hona chahiye, jaisa baaki")
print("suites ke liye already set hai).")
