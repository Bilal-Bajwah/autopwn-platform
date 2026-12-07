"""Structure, lookup and coverage tests for remediation_kb.py."""
import ast
import glob
import remediation_kb as kb

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")


def scanner_finding_types():
    """Every literal finding type passed to _finding() in scanner/*.py."""
    types = set()
    for path in sorted(glob.glob("scanner/*.py")):
        try:
            tree = ast.parse(open(path, encoding="utf-8").read())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                if (name == "_finding" and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)):
                    types.add(node.args[0].value)
    return sorted(types)


def main():
    check("KB has at least 60 base entries", len(kb.REMEDIATION_KB) >= 60)
    for ftype, e in kb.REMEDIATION_KB.items():
        check(f"{ftype}: all required fields", all(f in e for f in kb.REQUIRED_FIELDS))
        check(f"{ftype}: steps valid",
              isinstance(e.get("steps"), list) and e["steps"]
              and all(isinstance(x, str) and x for x in e["steps"]))
        check(f"{ftype}: snippets valid",
              isinstance(e.get("snippets"), dict) and e["snippets"]
              and all(isinstance(v, str) and v for v in e["snippets"].values()))
        check(f"{ftype}: effort/priority valid",
              e.get("effort") in kb.EFFORT_LEVELS and e.get("priority") in kb.PRIORITY_LEVELS)
        check(f"{ftype}: text fields non-empty",
              all(isinstance(e.get(k), str) and e[k].strip() for k in ("summary", "impact", "verify")))
        check(f"{ftype}: references valid",
              isinstance(e.get("references"), list) and e["references"])

    check("exact lookup", kb.get_remediation("Clickjacking") is not None)
    check("case-insensitive lookup", kb.get_remediation("  clickjacking ") is not None)
    check("variant resolves via parenthetical strip",
          kb.get_remediation("SQL Injection (time-blind)") is kb.get_remediation("SQL Injection"))
    check("alias resolves",
          kb.get_remediation("Weak TLS key size") is kb.get_remediation("Weak TLS Configuration"))
    check("unknown type returns None", kb.get_remediation("No Such Finding") is None)
    check("empty/None return None", kb.get_remediation("") is None and kb.get_remediation(None) is None)
    check("missing_types reports gaps",
          kb.missing_types(["Clickjacking", "No Such Finding"]) == ["No Such Finding"])
    check("every alias target exists",
          all(kb.get_remediation(t) is not None for t in kb.ALIASES))

    types = scanner_finding_types()
    gaps = kb.missing_types(types)
    check(f"scanner finding types found ({len(types)})", len(types) >= 80)
    check("EVERY scanner finding type has remediation", not gaps)
    for g in gaps:
        print(f"       missing remediation: {g}")

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
