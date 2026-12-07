"""Remediation entries exist for findings produced by Nuclei, NSE, OS detection and masscan."""
import remediation_kb as kb

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

ref = kb.get_remediation("Typosquatted Dependency Name")
check("reference entry exists", ref is not None)
for t in ("NSE: vulners", "NSE: smb-vuln-ms17-010", "Nuclei: Apache 2.4.49 Path Traversal",
          "Nuclei: Some Template (extra)", "OS Detection", "Extra open ports (masscan sweep)"):
    e = kb.get_remediation(t)
    check(f"remediation exists for '{t}'", e is not None)
    if e is not None and ref is not None:
        check(f"same fields as the other entries for '{t[:28]}'", set(e) == set(ref))
        check(f"has steps for '{t[:28]}'", any(isinstance(v, list) and v for v in e.values()))
check("existing entries still resolve", kb.get_remediation("Clickjacking") is not None)
check("unknown type still returns None", kb.get_remediation("zzz made up finding") is None)
print(f"RESULT: {passed} passed, {failed} failed")
