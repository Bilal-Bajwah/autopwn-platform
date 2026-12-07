"""Tests for report_remediation.py (renders a real PDF)."""
import os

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
    try:
        import report_remediation as rr
        from reportlab.platypus import SimpleDocTemplate, Table, Paragraph
    except ImportError as e:
        check(f"reportlab available ({e})", False)
        print(f"RESULT: {passed} passed, {failed} failed")
        return 1

    findings = [
        {"type": "SQL Injection (error-based)", "severity": "critical"},
        {"type": "SQL Injection (time-blind)", "severity": "critical"},
        {"type": "Clickjacking", "severity": "medium"},
        {"type": "Default Credentials Accepted", "severity": "critical"},
        {"type": "Totally <b>Unknown</b> & weird", "severity": "high"},
    ]
    story = rr.build_roadmap_flowables(findings)
    check("returns a non-empty list", isinstance(story, list) and len(story) > 3)
    check("first flowable is the heading", isinstance(story[0], Paragraph))
    tables = [f for f in story if isinstance(f, Table)]
    check("contains exactly one roadmap table", len(tables) == 1)
    check("table has header + 4 fix groups", len(tables[0]._cellvalues) == 5)

    empty = rr.build_roadmap_flowables([])
    check("empty findings give a short message", len(empty) == 2)
    check("None findings handled", len(rr.build_roadmap_flowables(None)) == 2)

    many = [{"type": f"Unknown Type {i}", "severity": "low"} for i in range(30)]
    s2 = rr.build_roadmap_flowables(many, max_rows=5)
    t2 = [f for f in s2 if isinstance(f, Table)][0]
    check("max_rows truncates the table", len(t2._cellvalues) == 6)

    out = "/tmp/rm_test.pdf"
    if os.path.exists(out):
        os.remove(out)
    try:
        SimpleDocTemplate(out).build(rr.build_roadmap_flowables(findings + many))
        ok = os.path.exists(out) and os.path.getsize(out) > 1000
    except Exception as e:
        print(f"    -> render error: {e}")
        ok = False
    check("renders to a valid PDF (markup in finding names is escaped)", ok)

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
