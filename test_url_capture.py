"""Part 11.3a - confirms the url field survives end-to-end:
scanner finding -> plugin_result string -> web_findings parser -> redteam
plan item's target_url column. Also confirms old rows (no url=) still parse.
"""
import os
import sqlite3
import tempfile

import redteam_db
import redteam_plan
import web_findings

passed = failed = 0


def check(label, ok):
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {label}")


def test_parse_with_url():
    f = web_findings.parse_fingerprint(
        "SQL Injection (error-based)",
        "param=id payload=' OR 1=1 severity=critical url=http://10.0.0.5/login.php?id=1",
        80,
    )
    check("url parsed out", f["url"] == "http://10.0.0.5/login.php?id=1")
    check("other fields unaffected", f["parameter"] == "id" and f["severity"] == "critical")


def test_parse_without_url_backward_compat():
    f = web_findings.parse_fingerprint(
        "JWT alg=none accepted", "param=- payload=- severity=high", 80
    )
    check("old row (no url=) still parses", f is not None)
    check("url defaults to empty string", f["url"] == "")


def test_parse_url_dash_placeholder():
    f = web_findings.parse_fingerprint(
        "Mass Assignment (json-POST)",
        "param=role payload=admin severity=high url=-",
        80,
    )
    check("dash url placeholder becomes empty", f["url"] == "")


def _temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY, target_ip TEXT)"
    )
    conn.execute(
        "CREATE TABLE web_fingerprints (id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " scan_id INTEGER, port INTEGER, plugin_name TEXT, plugin_result TEXT)"
    )
    conn.execute("INSERT INTO scans (id, target_ip) VALUES (1, '192.168.147.129')")
    conn.execute(
        "INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result) "
        "VALUES (1, 80, 'SQL Injection (error-based)', "
        "'param=id payload=1 severity=critical url=http://192.168.147.129/vuln.php?id=1')"
    )
    conn.commit()
    conn.close()
    return path


def test_target_url_reaches_plan_item():
    db_path = _temp_db()
    try:
        plan_id, count = redteam_plan.build_plan_from_scan(
            1, "192.168.147.129", "tester1", db_path=db_path
        )
        check("plan built", plan_id is not None and count == 1)
        conn = redteam_db.connect() if False else sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM redteam_plan_items WHERE plan_id = ?", (plan_id,)
        ).fetchone()
        conn.close()
        check("target_url column populated", row["target_url"] == "http://192.168.147.129/vuln.php?id=1")
    finally:
        os.remove(db_path)


def main():
    test_parse_with_url()
    test_parse_without_url_backward_compat()
    test_parse_url_dash_placeholder()
    test_target_url_reaches_plan_item()
    print(f"RESULT: {passed} passed, {failed} failed")


if __name__ == "__main__":
    main()
