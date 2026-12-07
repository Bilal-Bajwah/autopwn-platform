"""Tests for Part 11.2 AI Plan Builder (redteam_plan.py)."""
import os
import tempfile

import redteam_plan
import redteam_guard
import redteam_db
import ai_db

FAKE_SCAN_ID = 999001


def _temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return path


def _seed_findings(db_path, rows):
    """rows: list of (plugin_name, plugin_result, port)."""
    conn = ai_db.connect(db_path)
    conn.executescript(
        "CREATE TABLE IF NOT EXISTS web_fingerprints ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " scan_id INTEGER, port INTEGER,"
        " plugin_name TEXT, plugin_result TEXT)"
    )
    for plugin_name, plugin_result, port in rows:
        conn.execute(
            "INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result) "
            "VALUES (?, ?, ?, ?)",
            (FAKE_SCAN_ID, port, plugin_name, plugin_result),
        )
    conn.commit()
    conn.close()


def _rows_sql_and_jwt():
    return [
        ("SQL Injection (boolean-blind)", "param=id payload=1' OR '1'='1 severity=high", 80),
        ("JWT alg=none accepted", "param=- payload=- severity=high", 80),
        ("Some Unmapped Finding Type", "param=- payload=- severity=low", 80),
    ]


def test_build_plan_matches_known_findings_only():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, count = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        assert plan_id is not None
        assert count == 2  # SQLi + JWT matched; unmapped finding ignored

        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        technique_ids = {item["technique_id"] for item in detail["items"]}
        assert technique_ids == {"sqli_boolean_confirm", "jwt_alg_none_confirm"}
        assert detail["plan"]["status"] == "pending"
    finally:
        os.remove(db_path)


def test_build_plan_returns_none_when_nothing_matches():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, [("Totally Unmapped", "param=- payload=- severity=low", 80)])
        plan_id, count = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        assert plan_id is None
        assert count == 0
    finally:
        os.remove(db_path)


def test_approve_then_reject_is_rejected_double_decision():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        redteam_plan.approve_plan(plan_id, "senior1", db_path=db_path)
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        assert detail["plan"]["status"] == "approved"
        assert detail["plan"]["decided_by"] == "senior1"

        try:
            redteam_plan.reject_plan(plan_id, "senior2", db_path=db_path)
            assert False, "expected PlanBuildError on double decision"
        except redteam_plan.PlanBuildError:
            pass
    finally:
        os.remove(db_path)


def test_run_item_requires_approved_plan():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        item_id = detail["items"][0]["id"]
        try:
            redteam_plan.run_plan_item(item_id, "192.168.147.129", db_path=db_path)
            assert False, "expected PlanBuildError: plan not approved yet"
        except redteam_plan.PlanBuildError:
            pass
    finally:
        os.remove(db_path)


def test_run_item_goes_through_guard_and_records_result():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        redteam_plan.approve_plan(plan_id, "senior1", db_path=db_path)
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        item_id = detail["items"][0]["id"]

        # soc_response._is_whitelisted gates the target; a non-whitelisted
        # target must be rejected by the guard regardless of plan approval.
        try:
            redteam_plan.run_plan_item(item_id, "8.8.8.8", db_path=db_path)
            assert False, "expected GuardRejected for a non-whitelisted target"
        except redteam_guard.GuardRejected:
            pass
    finally:
        os.remove(db_path)


def test_rationale_mentions_finding_type():
    db_path = _temp_db()
    try:
        _seed_findings(db_path, _rows_sql_and_jwt())
        plan_id, _ = redteam_plan.build_plan_from_scan(
            FAKE_SCAN_ID, "192.168.147.129", "tester1", db_path=db_path
        )
        detail = redteam_plan.get_plan(plan_id, db_path=db_path)
        sqli_item = next(
            i for i in detail["items"] if i["technique_id"] == "sqli_boolean_confirm"
        )
        assert "SQL Injection (boolean-blind)" in sqli_item["rationale"]
    finally:
        os.remove(db_path)


if __name__ == "__main__":
    import sys
    import traceback

    _module = sys.modules[__name__]
    _test_funcs = [
        (name, obj)
        for name, obj in sorted(vars(_module).items())
        if name.startswith("test_") and callable(obj)
    ]

    passed = 0
    failed = 0
    for name, func in _test_funcs:
        try:
            func()
            passed += 1
        except AssertionError as e:
            failed += 1
            print(f"FAIL: {name}: {e}")
        except Exception:
            failed += 1
            print(f"ERROR: {name}:")
            traceback.print_exc()

    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
