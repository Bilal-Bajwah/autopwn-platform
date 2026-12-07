"""Every OWASP Top 10:2025 label in the code must use the official category number."""
import re, subprocess

OFFICIAL = {
 "Broken Access Control": "A01", "Security Misconfiguration": "A02",
 "Software Supply Chain Failures": "A03", "Cryptographic Failures": "A04",
 "Injection": "A05", "Insecure Design": "A06", "Authentication Failures": "A07",
 "Software or Data Integrity Failures": "A08",
 "Security Logging and Alerting Failures": "A09",
 "Mishandling of Exceptional Conditions": "A10",
}
passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

NAME = "|".join(sorted(list(OFFICIAL) + ["Software and Data Integrity Failures"], key=len, reverse=True))
pair = re.compile(r"(A\d{2}):2025[\s\"',:\u2014\u2013-]*(" + NAME + ")")
files = subprocess.run(
    "grep -rlE 'A[0-9]{2}:2025' --include=*.py . | grep -v 'backups/\\|archive\\|test_owasp_labels'",
    shell=True, capture_output=True, text=True).stdout.split()
check("label files found", len(files) >= 3)
total = 0
for f in sorted(files):
    s = open(f, encoding="utf-8").read()
    pairs = pair.findall(s)
    total += len(pairs)
    wrong = [(c, n) for c, n in pairs if OFFICIAL.get(n) != c]
    check(f"{f}: all {len(pairs)} labels use the official number", not wrong)
    check(f"{f}: no 'Software and Data Integrity' wording", "Software and Data Integrity" not in s)
check("at least 50 labels were audited", total >= 50)
print(f"RESULT: {passed} passed, {failed} failed")
