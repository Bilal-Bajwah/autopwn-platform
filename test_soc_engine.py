import sqlite3
import sys
import traceback

import soc_engine as se

se.AUDIT_ENABLED = False
se.RESPONSE_ENABLED = False

passed = 0
failed = 0


def check(name, condition):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name)


def guarded(fn):
    global failed
    try:
        fn()
    except Exception:
        failed += 1
        print("  [FAIL] section crashed: " + fn.__name__)
        traceback.print_exc()


def make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);
    CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, user_id INTEGER,
        target TEXT, decision TEXT, reason TEXT, decided_by TEXT NOT NULL DEFAULT 'system',
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target_ip TEXT, status TEXT);
    CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, port INTEGER,
        protocol TEXT, state TEXT, service_name TEXT, product TEXT, version TEXT);
    CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
        cve_id TEXT, severity TEXT);
    """)
    se.ensure_schema(conn)
    return conn


def add_audit(conn, event, reason=None, user_id=None, minutes_ago=1):
    conn.execute(
        "INSERT INTO audit_log (event_type, user_id, reason, decided_by, created_at) "
        "VALUES (?, ?, ?, 'system', datetime('now', ?))",
        (event, user_id, reason, "-%d minutes" % minutes_ago))
    conn.commit()


def add_failed(conn, email, n, minutes_ago=1):
    for _ in range(n):
        add_audit(conn, "login_failed", "Failed login attempt for email: " + email, None, minutes_ago)


def add_many(conn, event, user_id, n):
    for _ in range(n):
        add_audit(conn, event, None, user_id)


def make_scan(conn, target, status, ports, cves):
    sid = conn.execute("INSERT INTO scans (target_ip, status) VALUES (?, ?)", (target, status)).lastrowid
    for port, product, version in ports:
        conn.execute(
            "INSERT INTO services (scan_id, port, protocol, state, service_name, product, version) "
            "VALUES (?, ?, 'tcp', 'open', 'svc', ?, ?)", (sid, port, product, version))
    for cve, severity in cves:
        conn.execute("INSERT INTO vulnerabilities (scan_id, cve_id, severity) VALUES (?, ?, ?)",
                     (sid, cve, severity))
    conn.commit()
    return sid


def alerts(conn, rule):
    return conn.execute("SELECT * FROM soc_alerts WHERE rule_id = ? ORDER BY id", (rule,)).fetchall()


def section_schema():
    conn = make_conn()
    se.ensure_schema(conn)
    names = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master")}
    check("schema: tables exist and ensure_schema is repeatable",
          "soc_alerts" in names and "asset_baseline" in names)
    check("schema: partial unique index for open alerts exists", "idx_soc_alerts_open_dedup" in names)


def section_brute_force():
    conn = make_conn()
    add_failed(conn, "victim@example.com", 4)
    se.run_detection(conn, 10)
    check("brute force: 4 failures raise no alert", len(alerts(conn, "brute_force")) == 0)
    add_failed(conn, "victim@example.com", 1)
    se.run_detection(conn, 10)
    rows = alerts(conn, "brute_force")
    check("brute force: 5 failures raise one alert", len(rows) == 1)
    check("brute force: 5 failures are medium severity", rows[0]["severity"] == "medium")
    check("brute force: occurrences equals the failure count", rows[0]["occurrences"] == 5)
    check("brute force: MITRE tag recorded", (rows[0]["mitre"] or "").startswith("T1110"))
    again = se.run_detection(conn, 10)
    check("brute force: repeated detection creates no new alert",
          again["new_alerts"] == 0 and len(alerts(conn, "brute_force")) == 1)
    add_failed(conn, "victim@example.com", 5)
    se.run_detection(conn, 10)
    rows = alerts(conn, "brute_force")
    check("brute force: 10 failures escalate the same alert to high",
          len(rows) == 1 and rows[0]["severity"] == "high")
    add_failed(conn, "old@example.com", 8, minutes_ago=30)
    se.run_detection(conn, 10)
    check("brute force: events outside the window are ignored", len(alerts(conn, "brute_force")) == 1)
    add_failed(conn, "rbac.x@autopwn-test.invalid", 9)
    se.run_detection(conn, 10)
    check("brute force: reserved test domain is ignored", len(alerts(conn, "brute_force")) == 1)


def section_spraying():
    conn = make_conn()
    for i in range(5):
        add_failed(conn, "user%d@example.com" % i, 1)
    se.run_detection(conn, 10)
    rows = alerts(conn, "password_spraying")
    check("spraying: 5 different accounts raise a high alert", len(rows) == 1 and rows[0]["severity"] == "high")
    conn2 = make_conn()
    for i in range(4):
        add_failed(conn2, "user%d@example.com" % i, 1)
    se.run_detection(conn2, 10)
    check("spraying: 4 different accounts raise no alert", len(alerts(conn2, "password_spraying")) == 0)


def section_probing():
    conn = make_conn()
    for uid, email in ((1, "a@example.com"), (2, "b@example.com"), (3, "c@example.com"),
                       (4, "t@autopwn-test.invalid")):
        conn.execute("INSERT INTO users (id, email) VALUES (?, ?)", (uid, email))
    conn.commit()
    add_many(conn, "unauthorized_role_attempt", 1, 5)
    add_many(conn, "unauthorized_admin_attempt", 2, 15)
    add_many(conn, "unauthorized_role_attempt", 99, 7)
    add_many(conn, "unauthorized_role_attempt", 3, 4)
    add_many(conn, "unauthorized_role_attempt", 4, 20)
    se.run_detection(conn, 10)
    by_user = {r["user_id"]: r["severity"] for r in alerts(conn, "privilege_probing")}
    check("probing: 5 denied requests are medium", by_user.get(1) == "medium")
    check("probing: 15 denied requests are high", by_user.get(2) == "high")
    check("probing: deleted or unknown users are ignored", 99 not in by_user)
    check("probing: 4 denied requests raise no alert", 3 not in by_user)
    check("probing: reserved test domain is ignored", 4 not in by_user)


def section_blocked():
    conn = make_conn()
    conn.execute("INSERT INTO users (id, email) VALUES (1, 'a@example.com')")
    conn.execute("INSERT INTO users (id, email) VALUES (2, 'b@example.com')")
    conn.commit()
    add_many(conn, "login_blocked", 1, 3)
    add_many(conn, "login_blocked", 2, 2)
    se.run_detection(conn, 10)
    by_user = {r["user_id"] for r in alerts(conn, "blocked_account_retry")}
    check("blocked retry: 3 attempts raise an alert", 1 in by_user)
    check("blocked retry: 2 attempts raise no alert", 2 not in by_user)


def section_lifecycle():
    conn = make_conn()
    add_failed(conn, "victim@example.com", 5)
    se.run_detection(conn, 10)
    conn.execute("UPDATE soc_alerts SET status = 'resolved'")
    conn.commit()
    se.run_detection(conn, 10)
    rows = alerts(conn, "brute_force")
    open_rows = [r for r in rows if r["status"] == "new"]
    check("lifecycle: a resolved alert allows a fresh alert", len(rows) == 2 and len(open_rows) == 1)
    try:
        se.raise_alert(conn, "x", "bad severity", "urgent", "x:1")
        check("constraint: invalid severity is rejected", False)
    except sqlite3.IntegrityError:
        check("constraint: invalid severity is rejected", True)
    try:
        conn.execute("UPDATE soc_alerts SET status = 'bogus'")
        check("constraint: invalid status is rejected", False)
    except sqlite3.IntegrityError:
        check("constraint: invalid status is rejected", True)
    se.raise_alert(conn, "x", "first", "low", "x:2")
    try:
        conn.execute("INSERT INTO soc_alerts (rule_id, title, severity, dedup_key) "
                     "VALUES ('x', 'second', 'low', 'x:2')")
        check("constraint: two open alerts with one dedup_key are rejected", False)
    except sqlite3.IntegrityError:
        check("constraint: two open alerts with one dedup_key are rejected", True)


def section_drift():
    conn = make_conn()
    s1 = make_scan(conn, "10.0.0.5", "completed",
                   [(22, "OpenSSH", "4.7"), (80, "Apache", "2.2.8")], [("CVE-2011-0001", "High")])
    r1 = se.analyze_scan(conn, s1)
    check("drift: first completed scan creates the baseline", r1["status"] == "baseline_created")
    check("drift: baseline row stored",
          conn.execute("SELECT COUNT(*) AS c FROM asset_baseline").fetchone()["c"] == 1)
    s2 = make_scan(conn, "10.0.0.5", "completed",
                   [(22, "OpenSSH", "4.7"), (80, "Apache", "2.4.1"), (3306, "MySQL", "5.0"), (8080, "Jetty", "9")],
                   [("CVE-2011-0001", "High"), ("CVE-2012-0002", "Critical")])
    r2 = se.analyze_scan(conn, s2)
    check("drift: later scan is compared with the baseline", r2["status"] == "compared")
    check("drift: four differences raise four alerts", r2["new_alerts"] == 4)
    check("drift: risky new port 3306 is high",
          [a["severity"] for a in alerts(conn, "new_open_port") if "3306" in a["title"]] == ["high"])
    check("drift: ordinary new port 8080 is medium",
          [a["severity"] for a in alerts(conn, "new_open_port") if "8080" in a["title"]] == ["medium"])
    check("drift: version change is low", [a["severity"] for a in alerts(conn, "service_changed")] == ["low"])
    check("drift: new critical CVE is critical",
          [a["severity"] for a in alerts(conn, "new_vulnerability")] == ["critical"])
    r3 = se.analyze_scan(conn, s2)
    check("drift: analysing the same scan again creates no new alerts", r3["new_alerts"] == 0)
    s3 = make_scan(conn, "10.0.0.5", "completed", [(22, "OpenSSH", "4.7")], [("CVE-2011-0001", "High")])
    r4 = se.analyze_scan(conn, s3)
    check("drift: a closed port raises no alert", r4["findings"] == [])
    s4 = make_scan(conn, "10.0.0.5", "running", [], [])
    check("drift: a scan that is not completed is skipped",
          se.analyze_scan(conn, s4)["status"] == "skipped_not_completed")
    check("drift: unknown scan id is reported", se.analyze_scan(conn, 9999)["status"] == "scan_not_found")
    se.set_baseline(conn, "10.0.0.5", s2, "tester")
    check("drift: after accepting the new state nothing is reported", se.analyze_scan(conn, s2)["findings"] == [])
    row = conn.execute("SELECT set_by FROM asset_baseline WHERE target_ip = '10.0.0.5'").fetchall()
    check("drift: set_baseline replaces the old baseline", len(row) == 1 and row[0]["set_by"] == "tester")


for section in (section_schema, section_brute_force, section_spraying, section_probing,
                section_blocked, section_lifecycle, section_drift):
    guarded(section)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
