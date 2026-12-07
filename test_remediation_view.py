"""Tests for remediation_view.py."""
import remediation_view as rv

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
    # enrich_finding
    f = {"type": "Clickjacking", "severity": "medium"}
    e = rv.enrich_finding(f)
    check("enrich attaches remediation", e["remediation_available"] and e["remediation"])
    check("enrich does not mutate input", "remediation" not in f)
    check("enrich keeps original fields", e["type"] == "Clickjacking" and e["severity"] == "medium")
    u = rv.enrich_finding({"type": "Totally Unknown"})
    check("unknown type flagged unavailable", u["remediation_available"] is False and u["remediation"] is None)
    check("enrich handles None", rv.enrich_finding(None)["remediation_available"] is False)
    check("enrich_findings handles None/empty", rv.enrich_findings(None) == [] and rv.enrich_findings([]) == [])
    check("enrich_findings length", len(rv.enrich_findings([f, f])) == 2)

    # render_text
    entry = rv.kb.get_remediation("SQL Injection")
    t = rv.render_text(entry)
    for needle in ("Summary:", "Impact:", "Steps:", "Verify:", "Effort:", "References:"):
        check(f"render_text contains {needle}", needle in t)
    check("render_text None message", rv.render_text(None) == rv.NO_GUIDANCE)

    # render_html escaping
    evil = {"summary": "<script>alert(1)</script>", "impact": "a & b", "steps": ["<b>x</b>"],
            "snippets": {"<lang>": "if (a < b) { x(); }"}, "verify": "\"q\"",
            "effort": "low", "priority": "high", "references": ["<ref>"]}
    h = rv.render_html(evil)
    check("render_html escapes script tags", "<script>" not in h and "&lt;script&gt;" in h)
    check("render_html escapes snippet code", "a &lt; b" in h)
    check("render_html escapes ampersand", "a &amp; b" in h)
    check("render_html escapes steps and refs", "<b>x</b>" not in h and "<ref>" not in h)
    check("render_html None message", "No remediation guidance" in rv.render_html(None))
    real = rv.render_html(entry)
    check("render_html real entry has list and code", "<ol>" in real and "<pre><code>" in real)

    # build_roadmap
    findings = [
        {"type": "SQL Injection (error-based)", "severity": "critical"},
        {"type": "SQL Injection (time-blind)", "severity": "critical"},
        {"type": "Clickjacking", "severity": "medium"},
        {"type": "Missing HSTS header", "severity": "medium"},
        {"type": "Container/Docker Misconfiguration", "severity": "critical"},
        {"type": "Default Credentials Accepted", "severity": "critical"},
        {"type": "Totally Unknown", "severity": "high"},
    ]
    r = rv.build_roadmap(findings)
    labels = [x["label"] for x in r]
    check("roadmap groups SQL variants into one row", labels.count("SQL Injection") == 1)
    sql = next(x for x in r if x["label"] == "SQL Injection")
    check("SQL row counts both findings", sql["finding_count"] == 2 and len(sql["finding_types"]) == 2)
    check("roadmap row count", len(r) == 6)
    check("quick win ordered first", r[0]["label"] == "Default Credentials Accepted" and r[0]["quick_win"])
    check("same priority: more findings first", r[1]["label"] == "SQL Injection" and r[2]["label"] == "Container/Docker Misconfiguration")
    check("order numbers sequential", [x["order"] for x in r] == list(range(1, len(r) + 1)))
    unk = next(x for x in r if x["label"] == "Totally Unknown")
    check("unknown row has no remediation, uses severity", unk["has_remediation"] is False and unk["priority"] == "high")
    check("unknown ranks after criticals", unk["order"] == 4)
    check("known row carries steps", len(sql["steps"]) >= 3 and sql["has_remediation"])
    check("non-quick-win flagged correctly", not next(x for x in r if x["label"] == "Clickjacking")["quick_win"])
    check("empty roadmap", rv.build_roadmap([]) == [] and rv.build_roadmap(None) == [])
    check("roadmap does not mutate steps", rv.build_roadmap(findings)[1]["steps"] is not sql["steps"])

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
