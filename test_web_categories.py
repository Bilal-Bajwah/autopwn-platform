"""Regression test: every scanner web finding maps to the right report category."""
import chart_data as cd

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

EXPECTED = {
 "Cache Poisoning": "Security Misconfiguration",
 "HTTP Request Smuggling": "Security Misconfiguration",
 "Permissive Cross-Domain Policy": "Security Misconfiguration",
 "HTTP not redirected to HTTPS": "Cryptographic Failures",
 "Mixed content: passive resource over HTTP": "Cryptographic Failures",
 "Local File Inclusion (LFI)": "Broken Access Control",
 "Insecure Deserialization (serialized object in form field)": "Software or Data Integrity Failures",
 "Missing Subresource Integrity (external script)": "Software or Data Integrity Failures",
 "Missing Subresource Integrity (external stylesheet)": "Software or Data Integrity Failures",
 "Race Condition": "Exceptional Conditions",
 "CAPTCHA Not Enforced Server-Side": "Insecure Design",
 "Missing CAPTCHA/Bot Protection": "Insecure Design",
 "Server-Side Request Forgery (blind, timing-based)": "Broken Access Control",
 "HTTP Verb Tampering": "Broken Access Control",
 "Missing security header: x-frame-options": "Security Misconfiguration",
}
for name, want in EXPECTED.items():
    check(f"{name} -> {want}", cd.categorize_web_type(name) == want)

check("unknown name still falls back to Other", cd.categorize_web_type("zzz unknown thing") == "Other")
check("empty/None name does not crash", cd.categorize_web_type(None) == "Other")

rows = [{"plugin_name": n, "plugin_result": "severity=High"} for n in EXPECTED]
cats, matrix = cd.web_severity_matrix(rows)
check("matrix has no 'Other' row for known findings", "Other" not in cats)
check("matrix total equals row count", sum(sum(r) for r in matrix) == len(rows))
tot = cd.web_category_totals(rows)
check("category totals add up", sum(t for _, t in tot) == len(rows))
try:
    cd.takeaway_web(tot); check("takeaway_web works with new category", True)
except Exception as e:
    check(f"takeaway_web works with new category ({e})", False)

print(f"RESULT: {passed} passed, {failed} failed")
