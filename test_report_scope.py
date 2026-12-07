"""Test suite: the report scope page must not list an exploitation framework."""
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


story = []
rg._scope_page(story, {"target_ip": "192.0.2.10"})
texts = [item.getPlainText() for item in story if hasattr(item, "getPlainText")]
joined = "\n".join(texts)

check("scope page produced paragraphs", len(texts) > 0)
check("target IP is shown", "192.0.2.10" in joined)
check("no Metasploit in scope page", "metasploit" not in joined.lower())
check("Nmap is still listed", "Nmap" in joined)
check("custom probes are still listed", "Custom SQLi/XSS probes" in joined)
check("tools heading is present", "Tools used" in joined)
check("non-destructive statement is present", "non-destructive" in joined)
check("limitations section is present", "Limitations" in joined)

with open("report_generator.py", encoding="utf-8") as handle:
    source = handle.read()
check("source no longer lists Metasploit Framework",
      '"Metasploit Framework"' not in source)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
