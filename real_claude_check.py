#!/usr/bin/env python3
"""Manual check of the AI provider (NOT part of run_tests.sh, because real mode costs money).

  python3 real_claude_check.py --dry   uses the configured provider (mock): no key, no cost
  python3 real_claude_check.py         real mode: needs provider != mock and the API key in the environment

Step 1 sends one tiny prompt through the provider. Step 2 runs the normal SOC
analysis (ai_actions.analyze_alert) on the newest alert that meets the severity
threshold, exactly as the dashboard does.
"""
import sys
import traceback

DRY = "--dry" in sys.argv

import ai_actions
import ai_config
import ai_provider
from database import get_connection


def show(label, value, limit=400):
    text = repr(value)
    print("  %s: %s%s" % (label, text[:limit], " ..." if len(text) > limit else ""))


def pick_alert(conn, limit=60):
    """Newest alert whose severity meets the AI threshold: (table, id, severity)."""
    names = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%alert%'")]
    names.sort(key=lambda n: (n != "soc_alerts", n))
    for name in names:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % name)]
        if "id" not in cols or "severity" not in cols:
            continue
        rows = conn.execute("SELECT id, severity FROM %s ORDER BY id DESC LIMIT ?" % name,
                            (limit,)).fetchall()
        for row in rows:
            if ai_config.severity_meets_threshold(conn, row[1]):
                return name, row[0], row[1]
        return name, None, None
    return None, None, None


conn = get_connection()
provider_name = ai_config.get(conn, "provider")
print("provider setting:", provider_name, "| model:", ai_config.get(conn, "model"))
print("key present:", bool(ai_config.get_api_key()), "| masked:", ai_config.masked_key())
print("min severity:", ai_config.get(conn, "min_severity"),
      "| daily budget:", ai_config.get(conn, "daily_budget_usd"))

if not DRY:
    if provider_name == "mock":
        sys.exit("provider abhi mock hai: pehle enable_claude.sh chalayein (ya --dry use karein)")
    if not ai_config.get_api_key():
        sys.exit("API key environment mein nahi hai")

ok = True
print("\n[1] direct provider call")
try:
    prov = ai_provider.get_provider(conn)
    res = prov.complete("You are a connectivity test.",
                        'Reply with exactly this JSON and nothing else: {"ok": true}',
                        max_tokens=60, timeout=30)
    show("result", vars(res) if hasattr(res, "__dict__") else res)
except Exception:
    ok = False
    traceback.print_exc()

print("\n[2] SOC alert analysis (analyze_alert)")
table, alert_id, sev = pick_alert(conn)
print("  alert table:", table, "| alert id:", alert_id, "| severity:", sev)
if alert_id is None:
    print("  threshold ke oopar koi alert nahi: ek medium+ SOC alert banayein, phir dobara chalayein")
else:
    try:
        out = ai_actions.analyze_alert(conn, alert_id, force=True, actor="system")
        show("analysis result", out, 700)
    except Exception:
        ok = False
        traceback.print_exc()

print("\nRESULT:", "OK" if ok else "ERROR upar traceback dekhein")
if ok and not DRY:
    print("Kharcha band karna ho to: ./use_mock.sh phir ./restart_server.sh")
sys.exit(0 if ok else 1)
