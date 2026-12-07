"""Module 11.1 - safety foundation tests: catalog, db schema, guard."""

import os
import sys

import redteam_catalog
import redteam_db
import redteam_guard

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print("  [PASS]", name)
    else:
        failed += 1
        print("  [FAIL]", name, ("- " + detail) if detail else "")


print("== catalog ==")
ids = redteam_catalog.all_ids()
check("catalog has at least 5 techniques", len(ids) >= 5)
check("sqli_boolean_confirm is allowed", redteam_catalog.is_allowed("sqli_boolean_confirm"))
check("unknown technique id is not allowed", not redteam_catalog.is_allowed("totally_made_up_id"))
destructive = [i for i in ids if redteam_catalog.TECHNIQUES[i][3] is True]
check("no technique in the catalog is marked destructive", destructive == [], str(destructive))
check(
    "ssti_marker_confirm maps to ssti finding types",
    "ssti" in redteam_catalog.finding_types_for("ssti_marker_confirm"),
)
check("finding_types_for of unknown id returns empty list", redteam_catalog.finding_types_for("nope") == [])

print("== db schema ==")
conn = redteam_db.connect()
conn.execute(
    "INSERT INTO redteam_plans (target, created_by, reason) VALUES (?, ?, ?)",
    ("192.168.147.129", "bilal", "test plan"),
)
plan_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
conn.execute(
    "INSERT INTO redteam_plan_items (plan_id, seq, technique_id, target_detail, rationale) VALUES (?, ?, ?, ?, ?)",
    (plan_id, 1, "sqli_boolean_confirm", "/login?user=1", "test rationale"),
)
item_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
conn.execute(
    "INSERT INTO redteam_results (plan_item_id, status, evidence) VALUES (?, ?, ?)",
    (item_id, "not_confirmed", "no boolean difference observed"),
)
conn.commit()
row = conn.execute("SELECT target, status FROM redteam_plans JOIN redteam_plan_items ON redteam_plan_items.plan_id = redteam_plans.id WHERE redteam_plans.id = ?", (plan_id,)).fetchone()
check("a plan row round-trips through the schema", row is not None and row[0] == "192.168.147.129")
result_row = conn.execute("SELECT status FROM redteam_results WHERE plan_item_id = ?", (item_id,)).fetchone()
check("a result row round-trips through the schema", result_row is not None and result_row[0] == "not_confirmed")

print("== guard ==")
try:
    redteam_guard.check("sqli_boolean_confirm", "192.168.147.129")
    check("guard allows an allow-listed technique on a whitelisted target", True)
except redteam_guard.GuardRejected as e:
    check("guard allows an allow-listed technique on a whitelisted target", False, str(e))

try:
    redteam_guard.check("totally_made_up_id", "192.168.147.129")
    check("guard rejects a technique not on the allow-list", False)
except redteam_guard.GuardRejected:
    check("guard rejects a technique not on the allow-list", True)

try:
    redteam_guard.check("sqli_boolean_confirm", "8.8.8.8")
    check("guard rejects a non-whitelisted target", False)
except redteam_guard.GuardRejected:
    check("guard rejects a non-whitelisted target", True)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
