"""test_ai_detail.py - AI verdict panel and AI settings (Module 10, Part g)."""

import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ai_actions
import ai_api
import ai_db

passed = failed = 0
TMP = tempfile.mkdtemp(prefix="ai_detail_test_")
SENIOR = {"user_id": 2, "email": "u2@test", "role": "senior_defensive", "is_admin": 0, "type": "user"}
JUNIOR = {"user_id": 3, "email": "u3@test", "role": "junior_defensive", "is_admin": 0, "type": "user"}


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] %s %s" % (name, detail))


def guarded(fn):
    global failed
    try:
        fn()
    except Exception:
        failed += 1
        print("  [FAIL] section crashed: " + fn.__name__)
        traceback.print_exc()


def fresh():
    conn = sqlite3.connect(os.path.join(TMP, "t.db"))
    conn.row_factory = sqlite3.Row
    ai_db.ensure_schema(conn)
    ai_actions.ensure_schema(conn)
    return conn


def add_verdict(conn, alert_id, verdict, mitre='["T1110"]'):
    conn.execute(
        "INSERT INTO ai_verdicts (alert_id, provider, model, verdict, confidence, severity, "
        "summary, mitre) VALUES (?, 'mock', 'm', ?, 80, 'high', 'a summary', ?)",
        (alert_id, verdict, mitre))
    conn.commit()


def t_alert_view():
    print("-- GET /api/ai/alerts/<id> view")
    conn = fresh()
    out, st = ai_api.alert_view(conn, SENIOR, 7)
    check("an alert without a verdict gives 200 and verdict null",
          st == 200 and out["verdict"] is None and out["actions"] == [], out)
    check("AI is reported as off by default", out["ai_enabled"] is False)
    check("a senior defensive analyst can decide", out["can_decide"] is True)
    check("a junior defensive analyst cannot decide",
          ai_api.alert_view(conn, JUNIOR, 7)[0]["can_decide"] is False)
    add_verdict(conn, 7, "true_positive")
    out, st = ai_api.alert_view(conn, SENIOR, 7)
    check("the verdict is returned with decoded JSON fields",
          out["verdict"]["verdict"] == "true_positive" and out["verdict"]["mitre"] == ["T1110"]
          and out["verdict"]["injection_suspected"] is False, out)
    add_verdict(conn, 7, "false_positive")
    check("the newest verdict wins",
          ai_api.alert_view(conn, SENIOR, 7)[0]["verdict"]["verdict"] == "false_positive")
    check("other alerts are not mixed in", ai_api.alert_view(conn, SENIOR, 8)[0]["verdict"] is None)
    digest = ai_actions.compute_hash(1, 7, "block_ip", "203.0.113.9", 1)
    conn.execute(
        "INSERT INTO ai_actions (verdict_id, alert_id, action, target, reason, risk, state, "
        "approval_hash, expires_at) VALUES (1, 7, 'block_ip', '203.0.113.9', 't', 1, "
        "'pending_approval', ?, datetime('now', '+1 day'))", (digest,))
    conn.commit()
    out, st = ai_api.alert_view(conn, SENIOR, 7)
    check("actions of the alert are listed", len(out["actions"]) == 1 and out["actions"][0]["action"] == "block_ip")
    check("undo data is never exposed", all("undo_data" not in a for a in out["actions"]))


def t_wiring():
    print("-- wiring")
    api_src = open(os.path.join(HERE, "ai_api.py"), encoding="utf-8").read()
    check("ai_api has the per-alert route", '"/api/ai/alerts/<int:alert_id>"' in api_src)
    html = open(os.path.join(HERE, "templates", "index.html"), encoding="utf-8").read()
    start = html.find("/* autopwn-ai-detail */")
    end = html.find("/* end autopwn-ai-detail */")
    block = html[start:end] if start != -1 and end > start else ""
    check("the AI detail script block exists", bool(block))
    check("verdict panel reads the per-alert route", "/api/ai/alerts/" in block)
    check("the analyze button calls the analyze route", "/api/ai/analyze/" in block)
    check("settings read and write the config route", block.count("/api/ai/config") >= 2)
    check("settings are shown to administrators only", "isAdmin()" in block)
    check("the block never uses innerHTML", "innerHTML" not in block)
    check("an outdated panel is dropped when another alert is opened", "socOpenId !== d.id" in block)
    check("showSocDetail shows the verdict panel", "  aiShowVerdict(d);\n  if (!$('dlgSoc').open)" in html)
    check("loadAi refreshes the settings panel", "  aiSettings();\n  const decide" in html)
    check("run_tests.sh runs this suite", " test_ai_detail" in open(os.path.join(HERE, "run_tests.sh")).read())
    readme = open(os.path.join(HERE, "README.md"), encoding="utf-8").read()
    check("README documents the AI API", "/api/ai/status" in readme)
    check("README documents the API key variable", "AUTOPWN_ANTHROPIC_API_KEY" in readme)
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


for section in (t_alert_view, t_wiring):
    guarded(section)

shutil.rmtree(TMP, ignore_errors=True)
print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
