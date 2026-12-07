"""Regression suite: report wording polish (financial note, stage heading, roadmap ellipsis)."""
import sys

passed = 0
failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("  ok   - " + name)
    else:
        failed += 1
        print("  FAIL - " + name)


with open("report_generator.py", encoding="utf-8") as handle:
    src = handle.read()

check("old kill chain heading removed", "Cyber Kill Chain Stages Observed" not in src)
check("new attack stage heading present", "Potential Attack Stages (Mapped from Findings)" in src)
check("financial note says illustrative estimate", "an illustrative estimate" in src)
check("financial note says not a prediction of loss", "not a prediction of actual financial loss" in src)
check("scope page lists financial limitation", "Financial figures are illustrative estimates" in src)
check("old compromised label removed", "Target compromised" not in src)
check("unremediated exposure label present", "Unremediated exposure" in src)
check("compromise indicators label removed", "Compromise indicators" not in src)

try:
    import report_generator as rg
    long_row = rg._roadmap_table([{"severity": "High", "cve_id": "CVE-1", "description": "A" * 200}])
    got = long_row["30_days"][0][2]
    check("long description cut to 80 chars with ellipsis", len(got) == 80 and got.endswith("..."))
    short_row = rg._roadmap_table([{"severity": "Low", "cve_id": "CVE-2", "description": "short text"}])
    check("short description unchanged", short_row["90_days"][0][2] == "short text")
    med_row = rg._roadmap_table([{"severity": "Medium", "cve_id": "CVE-3", "description": "x"}])
    check("medium severity goes to 60 days", bool(med_row["60_days"]))
except Exception as exc:  # noqa: BLE001
    check("report_generator import and roadmap behaviour (%s)" % exc, False)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
