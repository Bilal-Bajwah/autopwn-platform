#!/usr/bin/env python3
"""
Patch m11_1i — fills in the 3 previously-unconfirmed redteam_catalog.py
techniques (cmdi_marker_confirm, jwt_alg_none_confirm,
exposed_file_head_confirm) now that their exact scanner strings are confirmed.
"""
import os
import shutil
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
TS = datetime.now().strftime("%Y%m%d-%H%M%S")
BACKUP_DIR = os.path.join(ROOT, "backups", f"m11_1i-{TS}")
os.makedirs(BACKUP_DIR, exist_ok=True)

CATALOG_PATH = os.path.join(ROOT, "scanner", "redteam_catalog.py")
TEST_PATH = os.path.join(ROOT, "tests", "test_redteam_catalog.py")

shutil.copy2(CATALOG_PATH, os.path.join(BACKUP_DIR, "redteam_catalog.py"))
shutil.copy2(TEST_PATH, os.path.join(BACKUP_DIR, "test_redteam_catalog.py"))
print(f"[backup] -> {BACKUP_DIR}")

# ---------------------------------------------------------------- catalog
with open(CATALOG_PATH, "r", encoding="utf-8") as f:
    catalog_src = f.read()

OLD_BLOCK = '''    # --- cmdi_marker_confirm, jwt_alg_none_confirm, exposed_file_head_confirm:
    #     intentionally NOT included yet — see STATUS NOTE above.
}

# Separately tracked so code/tests can tell "known but unconfirmed" apart
# from "doesn't exist at all".
TODO_UNCONFIRMED_TECHNIQUES = [
    "cmdi_marker_confirm",
    "jwt_alg_none_confirm",
    "exposed_file_head_confirm",
]'''

NEW_BLOCK = '''    # --- Command injection ---------------------------------------------------
    "cmdi_marker_confirm": [
        ("exact", "Command Injection (RCE)"),
    ],

    # --- JWT alg=none (note: scanner uses "=" not ":") ------------------------
    "jwt_alg_none_confirm": [
        ("exact", "JWT alg=none accepted"),
    ],

    # --- Sensitive file exposure + CI/CD config exposure (same technique) -----
    "exposed_file_head_confirm": [
        ("prefix", "Sensitive file exposed:"),
        ("exact", "CI/CD Pipeline Configuration Exposed"),
    ],
}

# All techniques are now confirmed and mapped above. Kept as an empty list
# (rather than removed) so any existing import of TODO_UNCONFIRMED_TECHNIQUES
# elsewhere keeps working without a code change.
TODO_UNCONFIRMED_TECHNIQUES: list[str] = []'''

assert OLD_BLOCK in catalog_src, "OLD_BLOCK not found verbatim — file may have changed since m11_1h"
catalog_src = catalog_src.replace(OLD_BLOCK, NEW_BLOCK)

with open(CATALOG_PATH, "w", encoding="utf-8") as f:
    f.write(catalog_src)
print(f"[patch] {CATALOG_PATH}")

# ---------------------------------------------------------------- tests
with open(TEST_PATH, "r", encoding="utf-8") as f:
    test_src = f.read()

OLD_TEST = '''def test_unconfirmed_techniques_are_not_in_catalog_yet():
    for technique in TODO_UNCONFIRMED_TECHNIQUES:
        assert technique not in REDTEAM_CATALOG'''

NEW_TEST = '''def test_unconfirmed_techniques_list_is_now_empty():
    # m11_1i confirmed all three previously-pending techniques.
    assert TODO_UNCONFIRMED_TECHNIQUES == []


def test_cmdi_marker_confirm_exact():
    assert match_finding("cmdi_marker_confirm", "Command Injection (RCE)")
    assert not match_finding("cmdi_marker_confirm", "Command Injection")


def test_jwt_alg_none_confirm_exact_uses_equals_not_colon():
    assert match_finding("jwt_alg_none_confirm", "JWT alg=none accepted")
    # guards against the colon-vs-equals mix-up found during m11_1i:
    assert not match_finding("jwt_alg_none_confirm", "JWT alg:none accepted")


def test_exposed_file_head_confirm_prefix_and_cicd_exact():
    assert match_finding("exposed_file_head_confirm", "Sensitive file exposed: /etc/passwd")
    assert match_finding("exposed_file_head_confirm", "Sensitive file exposed: .git/config")
    assert match_finding("exposed_file_head_confirm", "CI/CD Pipeline Configuration Exposed")
    assert not match_finding("exposed_file_head_confirm", "Something else exposed: x")'''

assert OLD_TEST in test_src, "OLD_TEST not found verbatim — file may have changed since m11_1h"
test_src = test_src.replace(OLD_TEST, NEW_TEST)

with open(TEST_PATH, "w", encoding="utf-8") as f:
    f.write(test_src)
print(f"[patch] {TEST_PATH}")

print()
print("Done. Ab ye run karo:")
print("  python3 -m pytest tests/test_redteam_catalog.py -v")
