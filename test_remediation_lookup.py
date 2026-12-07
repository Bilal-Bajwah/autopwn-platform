"""Tests for colon-prefix remediation lookup and web_findings placeholders."""
import remediation_kb as kb
import web_findings as wf

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")


def main():
    base = kb.get_remediation("Missing security header")
    check("base header entry exists", base is not None)
    check("header entry has all required fields", all(f in base for f in kb.REQUIRED_FIELDS))
    for h in ("content-security-policy", "x-frame-options", "x-content-type-options",
              "referrer-policy", "permissions-policy", "strict-transport-security"):
        check(f"colon variant resolves: {h}",
              kb.get_remediation(f"Missing security header: {h}") is base)
    check("colon lookup is case-insensitive",
          kb.get_remediation("MISSING SECURITY HEADER: X-Frame-Options") is base)
    check("unrelated colon types are not invented", kb.get_remediation("SSLyze:weak cipher") is None)
    check("enum4linux types are not invented", kb.get_remediation("enum4linux:general") is None)
    check("parenthetical lookup still works",
          kb.get_remediation("SQL Injection (time-blind)") is kb.get_remediation("SQL Injection"))
    check("exact lookup still works", kb.get_remediation("Clickjacking") is not None)
    check("unknown still None", kb.get_remediation("Nothing: here") is None)

    f = wf.parse_fingerprint("Missing security header: x-frame-options",
                             "param=- payload=- severity=low", 80)
    check("dash placeholders become empty strings", f["parameter"] == "" and f["payload"] == "")
    check("header finding keeps type and severity",
          f["type"].startswith("Missing security header") and f["severity"] == "low")
    check("None placeholders still become empty",
          wf.parse_fingerprint("T", "param=None payload=None severity=low")["parameter"] == "")

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
