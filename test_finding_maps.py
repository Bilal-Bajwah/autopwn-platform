"""Tests for CWE / OWASP 2025 mapping of scanner findings (Module 8)."""
import ast
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from scanner import webvuln_scan as wv  # noqa: E402

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"  [FAIL] {name}")


EXPECT = [
    ("Expired TLS certificate", "CWE-298", "A04:2025"),
    ("TLS certificate not yet valid", "CWE-298", "A04:2025"),
    ("TLS certificate expires soon", "CWE-298", "A04:2025"),
    ("Self-signed TLS certificate", "CWE-295", "A04:2025"),
    ("Untrusted TLS certificate issuer", "CWE-295", "A04:2025"),
    ("TLS certificate hostname mismatch", "CWE-297", "A04:2025"),
    ("TLS certificate validation failure", "CWE-295", "A04:2025"),
    ("Weak TLS certificate signature (sha1)", "CWE-327", "A04:2025"),
    ("Weak TLS key size", "CWE-326", "A04:2025"),
    ("Deprecated TLS protocol enabled (TLSv1.0)", "CWE-327", "A04:2025"),
    ("Weak TLS cipher accepted (RC4)", "CWE-327", "A04:2025"),
    ("Weak TLS cipher negotiated (short key)", "CWE-326", "A04:2025"),
    ("Missing HSTS header", "CWE-319", "A04:2025"),
    ("Weak HSTS policy (short max-age)", "CWE-319", "A04:2025"),
    ("Cookie without Secure flag", "CWE-614", "A02:2025"),
    ("Cookie without HttpOnly flag", "CWE-1004", "A02:2025"),
    ("Cookie without SameSite attribute", "CWE-1275", "A02:2025"),
    ("SameSite=None cookie without Secure", "CWE-1275", "A02:2025"),
    ("Password form served over HTTP", "CWE-523", "A04:2025"),
    ("HTTP Basic authentication over cleartext", "CWE-523", "A04:2025"),
    ("HTTP not redirected to HTTPS", "CWE-319", "A04:2025"),
    ("Mixed content: active script over HTTP", "CWE-319", "A04:2025"),
    ("Mixed content: passive resource over HTTP", "CWE-319", "A04:2025"),
    ("Static session identifier", "CWE-330", "A04:2025"),
    ("Predictable session identifier (sequential)", "CWE-330", "A04:2025"),
    ("Numeric session identifier", "CWE-330", "A04:2025"),
    ("Short session identifier", "CWE-331", "A04:2025"),
    ("Private key exposed", "CWE-538", "A04:2025"),
    ("Weak password hash exposed", "CWE-328", "A04:2025"),
    ("SQL Injection (error-based)", "CWE-89", "A05:2025"),
    ("Reflected XSS", "CWE-79", "A05:2025"),
    ("Command Injection (RCE)", "CWE-78", "A05:2025"),
    ("SSTI (Server-Side Template Injection)", "CWE-94", "A05:2025"),
    ("Open Redirect", "CWE-601", "A01:2025"),
    ("SSRF", "CWE-918", "A01:2025"),
    ("Framework debug mode enabled (Django debug page)", "CWE-489", "A10:2025"),
    ("Verbose error disclosure (Python traceback)", "CWE-209", "A10:2025"),
    ("Unhandled exception on malformed input", "CWE-248", "A10:2025"),
    ("Outdated JavaScript library", "CWE-1395", "A03:2025"),
    ("CORS misconfiguration", "CWE-942", "A02:2025"),
    ("JWT none algorithm", "CWE-347", "A07:2025"),
    ("JWT Weak Signing Secret (HS256)", "CWE-347", "A07:2025"),
    ("Default Credentials Accepted", "CWE-798", "A07:2025"),
    ("User Enumeration (status code differs)", "CWE-203", "A07:2025"),
    ("User Enumeration (response length differs)", "CWE-203", "A07:2025"),
    ("Missing Brute-Force Protection", "CWE-307", "A07:2025"),
    ("Session Fixation (session ID not rotated on login)", "CWE-384", "A07:2025"),
    ("Missing Subresource Integrity (external script)", "CWE-830", "A08:2025"),
    ("Missing Subresource Integrity (external stylesheet)", "CWE-830", "A08:2025"),
    ("Insecure Deserialization (serialized object in cookie)", "CWE-502", "A08:2025"),
    ("Insecure Deserialization (serialized object in form field)", "CWE-502", "A08:2025"),
    ("Unsigned Client-Side Privilege Data (cookie)", "CWE-565", "A08:2025"),
    ("CI/CD Pipeline Configuration Exposed", "CWE-538", "A08:2025"),
    ("Directory Listing Enabled", "CWE-548", "A02:2025"),
    ("HTTP TRACE Method Enabled", "CWE-16", "A02:2025"),
    ("Permissive Cross-Domain Policy", "CWE-942", "A02:2025"),
    ("Default Server Page Exposed", "CWE-1188", "A02:2025"),
    ("Password Reset Token Weakness", "CWE-640", "A07:2025"),
    ("Missing Rate Limiting", "CWE-770", "A02:2025"),
    ("GraphQL Introspection Enabled", "CWE-200", "A02:2025"),
    ("Potential DOM XSS Sink", "CWE-79", "A05:2025"),
    ("Subdomain Takeover Candidate", "CWE-16", "A02:2025"),
    ("Typosquatted Dependency Name", "CWE-1357", "A03:2025"),
]


def literal_types(path):
    """Every literal first argument of _finding(...) in the scanner source."""
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    found = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_finding"
                and node.args):
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found.add(arg.value)
            elif isinstance(arg, ast.JoinedStr):
                found.add("".join(v.value if isinstance(v, ast.Constant) else "X"
                                  for v in arg.values))
    return sorted(found)


def main():
    for label, cwe, owasp in EXPECT:
        got_cwe = wv._map_cwe(label)
        got_owasp = wv._map_owasp(label) or ""
        check(f"{label}: CWE {cwe} (got {got_cwe})", got_cwe == cwe)
        check(f"{label}: OWASP {owasp} (got {got_owasp})", got_owasp.startswith(owasp))

    def _mitre_id(label):
        return (wv._map_mitre(label) or {}).get("id")

    MITRE_EXPECT = [
        ("Missing Brute-Force Protection", "T1110"),
        ("Default Credentials Accepted", "T1078.001"),
        ("User Enumeration (status code differs)", "T1087"),
        ("User Enumeration (response length differs)", "T1087"),
        ("Session Fixation (session ID not rotated on login)", "T1539"),
        ("JWT Weak Signing Secret (HS256)", "T1550.001"),
        ("Command Injection (RCE)", "T1203"),
        ("SQL Injection (error-based)", "T1190"),
        ("Missing Subresource Integrity (external script)", "T1195.002"),
        ("Insecure Deserialization (serialized object in cookie)", "T1190"),
        ("Unsigned Client-Side Privilege Data (cookie)", "T1565"),
        ("CI/CD Pipeline Configuration Exposed", "T1195"),
        ("Directory Listing Enabled", "T1083"),
        ("HTTP TRACE Method Enabled", "T1190"),
        ("Permissive Cross-Domain Policy", "T1189"),
        ("Default Server Page Exposed", "T1592"),
        ("Password Reset Token Weakness", "T1110"),
        ("Missing Rate Limiting", "T1499"),
        ("GraphQL Introspection Enabled", "T1592"),
        ("Potential DOM XSS Sink", "T1059.007"),
        ("Subdomain Takeover Candidate", "T1584.001"),
        ("Typosquatted Dependency Name", "T1195.001"),
    ]
    for label, tid in MITRE_EXPECT:
        check(f"{label}: MITRE {tid} (got {_mitre_id(label)})", _mitre_id(label) == tid)
    check("'Force' no longer matches the RCE pattern",
          _mitre_id("Missing Brute-Force Protection") != "T1203")

    check("no legacy-year label is left in the OWASP map",
          all((":" + "2021") not in o for _, o in wv._OWASP))

    hits = wv._load_excdb().analyze_response(500, "<h1>Server Error in '/' Application.</h1>")
    check("ASP.NET error page is recognised as a debug page",
          any(h["key"] == "aspnet" and h["kind"] == "debug" for h in hits))

    types = literal_types(os.path.join(HERE, "scanner", "webvuln_scan.py"))
    missing = [t for t in types if not wv._map_cwe(t) or not wv._map_owasp(t)]
    print(f"[INFO] {len(types)} literal finding types, {len(missing)} without a full CWE + OWASP mapping")
    for t in missing[:80]:
        print(f"[INFO]   unmapped: CWE={wv._map_cwe(t)} OWASP={wv._map_owasp(t)} | {t}")

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
