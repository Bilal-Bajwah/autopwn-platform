"""test_ai_ui.py - AI card on the SOC tab (Module 10, Part f)."""

import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
passed = failed = 0


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] %s %s" % (name, detail))


html = open(os.path.join(HERE, "templates", "index.html"), encoding="utf-8").read()
start = html.find("/* autopwn-ai-card */")
end = html.find("/* end autopwn-ai-card */")
block = html[start:end] if start != -1 and end > start else ""

for ident in ("aiCard", "aiBody", "aiState", "aiRefresh", "aiNote", "aiPending", "aiChain"):
    check("markup has #" + ident, 'id="%s"' % ident in html)
check("the AI script block exists", bool(block))
check("the block calls the status and actions endpoints",
      "/api/ai/status" in block and "/api/ai/actions" in block)
check("approvals send the approval hash", "expected_hash" in block)
check("step-up sends the password and the code", "password" in block and "code" in block)
check("the password prompt is masked", "type = 'password'" in block)
check("the block never uses innerHTML", "innerHTML" not in block)
check("loadSoc refreshes the AI card", "  loadAi();\n  renderSoc();\n  loadResponse();\n  loadSocReport();\n}" in html)
check("run_tests.sh runs this suite", " test_ai_ui" in open(os.path.join(HERE, "run_tests.sh")).read())

node = shutil.which("node")
if node:
    scripts = [s for s in re.findall(r"<script>(.*?)</script>", html, re.S) if s.strip()]
    code = max(scripts, key=len) if scripts else ""
    tmp = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
    tmp.write(code)
    tmp.close()
    res = subprocess.run([node, "--check", tmp.name], capture_output=True, text=True)
    os.unlink(tmp.name)
    check("dashboard JavaScript passes node --check", res.returncode == 0, res.stderr[:300])
else:
    check("node is not installed, syntax check skipped", True)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
