"""Test suite: report polish (headings, zero-finding wording, number format)."""
import sys

import report_generator as rg

passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print("  PASS: " + name)
    else:
        failed += 1
        print("  FAIL: " + name)


with open("report_generator.py", encoding="utf-8") as handle:
    source = handle.read()

check("old ATT&CK heading removed", '"MITRE ATT&CK Techniques Observed"' not in source)
check("kill chain heading present", '"Potential Attack Stages (Mapped from Findings)"' in source)
check("no 'penetration test' wording", "penetration test" not in source.lower())
check("scope line says vulnerability assessment",
      "Authorized internal lab vulnerability assessment" in source)
check("zero-vulnerability sentence present",
      "No vulnerabilities were identified in this scan" in source)
check("non-zero sentence still present",
      "potential vulnerabilities were identified" in source
      and "should be reviewed and remediated" in source)

story = []
rg._financial_section(story, {"financial_impact": {
    "downtime_cost": 9000.0, "recovery_cost": 3750.0,
    "reputation_cost": 7500.0, "regulatory_cost": 18750.0,
    "total_estimate": 39000.0}})
texts = []
for item in story:
    if hasattr(item, "_cellvalues"):
        for row in item._cellvalues:
            for cell in row:
                if hasattr(cell, "getPlainText"):
                    texts.append(cell.getPlainText())
    elif hasattr(item, "getPlainText"):
        texts.append(item.getPlainText())
joined = "\n".join(texts)

check("financial table produced text", len(texts) > 0)
check("downtime formatted as $9,000", "$9,000" in joined and "$9,000.0" not in joined)
check("total formatted as $39,000", "$39,000" in joined and "$39,000.0" not in joined)
check("labels still present", "Downtime cost" in joined and "TOTAL (estimate)" in joined)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
