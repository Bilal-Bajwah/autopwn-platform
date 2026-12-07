"""Every finding type built from a variable or f-string must resolve to remediation text."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import remediation_kb as kb

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def has_rem(t):
    r = kb.get_remediation(t)
    return bool(r) and (not isinstance(r, dict) or bool(r.get("steps")))


SAMPLES = [
    "Outdated PHP version (CVE-2026-109618)", "Vulnerable JavaScript library (jquery 1.2.3)",
    "Exposed dependency manifest (/package.json)", "Debug interface exposed (phpinfo())",
    "Host Header Injection (X-Forwarded-Host reflected in body)",
    "Host Header Injection (Host used in redirect)",
    "End-of-life web server software (Apache HTTP Server 2.2.8)",
    "Vulnerable web server version (CVE-2011-3192)",
    "End-of-life CMS version (WordPress 3.0)", "CMS version disclosure (WordPress 3.0)",
    "Weak TLS certificate signature (sha1WithRSAEncryption)", "Deprecated TLS protocol enabled (TLSv1.0)",
    "Weak TLS cipher accepted (RC4)", "Mixed content: active script over HTTP",
    "Missing security header: x-frame-options", "Sensitive file exposed: /.env",
    "Debug mode enabled: Django", "WAF detected: Cloudflare", "Mass Assignment (PUT)",
]
for s in SAMPLES:
    check("remediation for: " + s, has_rem(s))

try:
    from scanner import webvuln_scan as w
    for code, row in w._TLS_VERIFY_TABLE.items():
        check("TLS table label: " + row[0], has_rem(row[0]))
except Exception as exc:
    check("import scanner TLS table: %s" % exc, False)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
