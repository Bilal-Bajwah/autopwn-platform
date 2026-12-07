"""Tests for compliance control mapping (OWASP 2025 labels, word boundaries)."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compliance_mapping as cm  # noqa: E402

# the lookup cache must not hide rule changes or be polluted by tests
cm._get_cached = lambda key: None
cm._set_cached = lambda key, value: None

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"  [FAIL] {name}")


def ctrls(text):
    return [tuple(c) for c in cm.map_finding_to_controls(None, text)]


INJ = ("PCI-DSS", "Req 6.2.4", "Prevent injection")
A05 = ("OWASP", "A05:2025", "Injection")
A01 = ("OWASP", "A01:2025", "Broken Access Control")


def main():
    check("no OWASP 2021 control id is left in the rules",
          all(":2021" not in c[1] for _, controls in cm._COMPLIANCE_RULES for c in controls))
    check("sql injection -> A05:2025", A05 in ctrls("sql injection in login form"))
    check("xss -> A05:2025", A05 in ctrls("reflected cross-site scripting xss"))
    check("path traversal -> A01:2025", A01 in ctrls("path traversal allows file read"))
    check("csrf -> A01:2025", A01 in ctrls("csrf token missing"))
    check("ssrf -> A01:2025", A01 in ctrls("ssrf in image fetcher"))
    check("real RCE still maps to injection controls",
          INJ in ctrls("remote code execution via rce"))

    check("'Brute-Force' no longer matches the rce rule",
          INJ not in ctrls("brute force login attempts"))
    check("'source' no longer matches the rce rule",
          INJ not in ctrls("source code disclosure"))
    check("'restricted' no longer matches the api/rest rule",
          ("OWASP", "API1:2023", "Broken Object Level Authorization")
          not in ctrls("restricted admin area"))
    check("'curious' no longer matches the ios rule",
          ("OWASP", "MASVS-NETWORK", "Network communication")
          not in ctrls("curious scenarios"))
    check("'circular' no longer matches the irc rule",
          ("ISO 27001", "A.8.7", "Protection against malware")
          not in ctrls("circular dependency"))

    check("real REST API still maps to API controls",
          ("OWASP", "API1:2023", "Broken Object Level Authorization")
          in ctrls("rest api exposes records"))
    check("unknown finding falls back to the default mapping",
          ctrls("unknown finding xyz") == [tuple(c) for c in cm._DEFAULT_MAPPING])

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
