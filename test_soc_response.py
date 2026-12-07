import contextlib
import io
import logging
import os
import shutil
import sqlite3
import sys
import tempfile
import traceback

from flask import Flask

import notifier
import rbac
import soc_api
import soc_engine
import soc_response

ENV_KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "AUTOPWN_MAIL_FROM", "AUTOPWN_SMTP_STARTTLS")
SAVED_ENV = {key: os.environ.get(key) for key in ENV_KEYS}
for _key in ENV_KEYS:
    os.environ.pop(_key, None)

soc_engine.AUDIT_ENABLED = False
soc_response.AUDIT_ENABLED = False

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


def no_real_db():
    raise AssertionError("the real database must not be used by this test")


def no_real_smtp(*args, **kwargs):
    raise AssertionError("no real e-mail may be sent by this test")


notifier._connect = no_real_db
notifier._smtp_send = no_real_smtp


class Stubs:
    conn = None
    pause_calls = []
    remediate_calls = []
    whitelisted = True
    platform_host = False
    outcome = {"status": "applied", "message": "Fix applied"}

    @classmethod
    def reset(cls):
        cls.conn = None
        cls.pause_calls = []
        cls.remediate_calls = []
        cls.whitelisted = True
        cls.platform_host = False
        cls.outcome = {"status": "applied", "message": "Fix applied"}


def fake_pause(user_id, reason):
    Stubs.pause_calls.append((user_id, reason))
    Stubs.conn.execute("UPDATE users SET account_status = 'suspended' WHERE id = ?", (user_id,))
    Stubs.conn.commit()


def fake_remediate(scan_id, vulnerability_id, cve_id, target_ip):
    Stubs.remediate_calls.append((scan_id, vulnerability_id, cve_id, target_ip))
    if cve_id == "CVE-2020-0001":
        raise RuntimeError("simulated failure")
    return dict(Stubs.outcome)


soc_response._pause_user = fake_pause
soc_response._remediate = fake_remediate
soc_response._is_whitelisted = lambda address: Stubs.whitelisted
soc_response._is_platform_host = lambda address: Stubs.platform_host


def make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
    CREATE TABLE users (id INTEGER PRIMARY KEY, full_name TEXT, email TEXT, role TEXT,
        is_admin INTEGER NOT NULL DEFAULT 0, account_status TEXT NOT NULL DEFAULT 'active',
        email_verified INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target_ip TEXT, status TEXT);
    CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, port INTEGER,
        protocol TEXT, state TEXT, service_name TEXT, product TEXT, version TEXT);
    CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
        cve_id TEXT, severity TEXT);
    CREATE TABLE platform_settings (id INTEGER PRIMARY KEY CHECK (id = 1),
        kill_switch_active INTEGER NOT NULL DEFAULT 0);
    INSERT INTO platform_settings (id, kill_switch_active) VALUES (1, 0);
    INSERT INTO users VALUES (1, 'Admin', 'admin@example.test', 'admin', 1, 'active', 1);
    INSERT INTO users VALUES (2, 'Insider', 'insider@example.test', 'junior_offensive', 0, 'active', 1);
    INSERT INTO users VALUES (3, 'Second', 'second@example.test', 'junior_defensive', 0, 'active', 1);
    INSERT INTO users VALUES (4, 'Gone', 'gone@example.test', 'junior_offensive', 0, 'suspended', 1);
    """)
    soc_engine.ensure_schema(conn)
    soc_response.ensure_schema(conn)
    return conn


def fresh():
    Stubs.reset()
    conn = make_conn()
    Stubs.conn = conn
    return conn


def add_alert(conn, rule, severity, key, user_id=None, scan_id=None, target="10.0.0.5", title=None):
    cur = conn.execute(
        "INSERT INTO soc_alerts (rule_id, title, severity, target, user_id, scan_id, detail, dedup_key) "
        "VALUES (?, ?, ?, ?, ?, ?, 'detail text', ?)",
        (rule, title or ("Alert " + key), severity, target, user_id, scan_id, key))
    conn.commit()
    return cur.lastrowid


def add_vuln_scan(conn, target, cve, with_vuln=True):
    scan_id = conn.execute("INSERT INTO scans (target_ip, status) VALUES (?, 'completed')", (target,)).lastrowid
    vuln_id = None
    if with_vuln:
        vuln_id = conn.execute(
            "INSERT INTO vulnerabilities (scan_id, cve_id, severity) VALUES (?, ?, 'High')",
            (scan_id, cve)).lastrowid
    conn.commit()
    return scan_id, vuln_id


def vuln_alert(conn, cve, target="10.0.0.5", severity="critical", with_scan=True, key=None, with_vuln=True):
    scan_id, vuln_id = add_vuln_scan(conn, target, cve, with_vuln)
    key = key or "new_vulnerability:%s:%s" % (target, cve)
    alert_id = add_alert(conn, "new_vulnerability", severity, key,
                         scan_id=scan_id if with_scan else None, target=target,
                         title="New vulnerability " + cve)
    return alert_id, scan_id, vuln_id


def run(conn):
    with contextlib.redirect_stdout(io.StringIO()):
        return soc_response.sweep(conn)


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


def response_rows(conn, alert_id):
    return conn.execute("SELECT * FROM soc_response_log WHERE alert_id = ? ORDER BY id", (alert_id,)).fetchall()


def last_response(conn, alert_id):
    return conn.execute(
        "SELECT * FROM soc_response_log WHERE alert_id = ? ORDER BY id DESC LIMIT 1", (alert_id,)).fetchone()


def user_status(conn, user_id):
    return conn.execute("SELECT account_status FROM users WHERE id = ?", (user_id,)).fetchone()["account_status"]


def notif_count(conn, kind, to_addr=None):
    if to_addr:
        return conn.execute("SELECT COUNT(*) AS c FROM notification_log WHERE kind = ? AND to_addr = ?",
                            (kind, to_addr)).fetchone()["c"]
    return conn.execute("SELECT COUNT(*) AS c FROM notification_log WHERE kind = ?", (kind,)).fetchone()["c"]


def notif_key_count(conn, key):
    return conn.execute("SELECT COUNT(*) AS c FROM notification_log WHERE dedupe_key = ?", (key,)).fetchone()["c"]


def section_mode():
    conn = fresh()
    check("mode: the default is monitor", soc_response.get_mode(conn) == "monitor")
    soc_response.set_mode(conn, "active", "admin@example.test")
    check("mode: the administrator can switch to active", soc_response.get_mode(conn) == "active")
    row = conn.execute("SELECT updated_by FROM soc_settings WHERE key = 'response_mode'").fetchone()
    check("mode: who changed it is recorded", row is not None and row["updated_by"] == "admin@example.test")
    try:
        soc_response.set_mode(conn, "turbo", "x")
        check("mode: an unknown mode is refused", False)
    except ValueError:
        check("mode: an unknown mode is refused", True)
    check("mode: an unknown mode changes nothing", soc_response.get_mode(conn) == "active")


def section_notify():
    conn = fresh()
    add_alert(conn, "brute_force", "high", "bf:1", target="victim@example.test")
    medium = add_alert(conn, "brute_force", "medium", "bf:2", target="other@example.test")
    first = run(conn)
    check("notify: a high alert is mailed to the administrator", notif_count(conn, "soc_alert") == 1)
    check("notify: the sweep counts the notification", first["notified"] == 1)
    check("notify: a medium alert is not mailed", notif_key_count(conn, "alert:%d" % medium) == 0)
    second = run(conn)
    check("notify: the same alert is not mailed again",
          second["notified"] == 0 and notif_count(conn, "soc_alert") == 1)
    check("notify: a rule without a playbook takes no action",
          conn.execute("SELECT COUNT(*) AS c FROM soc_response_log").fetchone()["c"] == 0)
    gone = add_alert(conn, "privilege_probing", "high", "pp:resolved", user_id=2)
    conn.execute("UPDATE soc_alerts SET status = 'resolved' WHERE id = ?", (gone,))
    conn.commit()
    run(conn)
    check("notify: a resolved alert is ignored",
          len(response_rows(conn, gone)) == 0 and notif_key_count(conn, "alert:%d" % gone) == 0)


def section_suspend():
    conn = fresh()
    a = add_alert(conn, "privilege_probing", "high", "pp:2", user_id=2, target="insider@example.test")
    run(conn)
    rows = response_rows(conn, a)
    check("suspend: monitor mode only records what it would do",
          len(rows) == 1 and rows[0]["status"] == "simulated" and rows[0]["action"] == "suspend_account")
    check("suspend: monitor mode does not touch the account",
          user_status(conn, 2) == "active" and Stubs.pause_calls == [])
    run(conn)
    check("suspend: monitor mode does not repeat itself", len(response_rows(conn, a)) == 1)
    soc_response.set_mode(conn, "active", "test")
    summary = run(conn)
    check("suspend: active mode suspends the account", user_status(conn, 2) == "suspended")
    check("suspend: the executed action is recorded", last_response(conn, a)["status"] == "executed")
    check("suspend: the pause is requested once and names the alert",
          len(Stubs.pause_calls) == 1 and Stubs.pause_calls[0][0] == 2
          and ("alert #%d" % a) in Stubs.pause_calls[0][1])
    run(conn)
    check("suspend: a handled alert is not handled again",
          len(Stubs.pause_calls) == 1 and len(response_rows(conn, a)) == 2)
    check("suspend: the employee is told about the suspension",
          notif_count(conn, "account_suspended", "insider@example.test") == 1)
    check("suspend: the summary counts the executed action",
          summary["executed"] == 1 and summary["mode"] == "active")

    admin_alert = add_alert(conn, "privilege_probing", "high", "pp:1", user_id=1)
    medium_alert = add_alert(conn, "privilege_probing", "medium", "pp:3m", user_id=3)
    suspended_alert = add_alert(conn, "privilege_probing", "high", "pp:4", user_id=4)
    unknown_alert = add_alert(conn, "privilege_probing", "high", "pp:999", user_id=999)
    nouser_alert = add_alert(conn, "privilege_probing", "high", "pp:none", user_id=None)
    run(conn)
    row = last_response(conn, admin_alert)
    check("suspend: an administrator account is never suspended",
          row["status"] == "blocked" and user_status(conn, 1) == "active")
    check("suspend: a medium alert takes no action", response_rows(conn, medium_alert) == [])
    row = last_response(conn, suspended_alert)
    check("suspend: an account that is already suspended is blocked",
          row["status"] == "blocked" and "already" in row["detail"])
    check("suspend: an account that no longer exists is blocked",
          last_response(conn, unknown_alert)["status"] == "blocked")
    check("suspend: an alert without a user is blocked",
          last_response(conn, nouser_alert)["status"] == "blocked")
    check("suspend: none of the blocked alerts caused a pause", len(Stubs.pause_calls) == 1)

    kill_alert = add_alert(conn, "privilege_probing", "high", "pp:3k", user_id=3)
    conn.execute("UPDATE platform_settings SET kill_switch_active = 1")
    conn.commit()
    run(conn)
    row = last_response(conn, kill_alert)
    check("suspend: the kill switch blocks the action",
          row["status"] == "blocked" and "kill switch" in row["detail"] and user_status(conn, 3) == "active")
    conn.execute("UPDATE platform_settings SET kill_switch_active = 0")
    conn.execute("DROP TABLE platform_settings")
    conn.commit()
    unreadable = add_alert(conn, "privilege_probing", "high", "pp:3u", user_id=3)
    run(conn)
    row = last_response(conn, unreadable)
    check("suspend: an unreadable kill switch blocks the action (fail safe)",
          row["status"] == "blocked" and user_status(conn, 3) == "active")

    conn2 = fresh()
    soc_response.set_mode(conn2, "active", "test")
    try:
        soc_response._pause_user = lambda user_id, reason: None
        noop = add_alert(conn2, "privilege_probing", "high", "pp:2n", user_id=2)
        run(conn2)
        row = last_response(conn2, noop)
        check("suspend: a pause that changes nothing is reported as failed",
              row["status"] == "failed" and "not suspended" in row["detail"])

        def raiser(user_id, reason):
            raise RuntimeError("boom")

        soc_response._pause_user = raiser
        boom = add_alert(conn2, "privilege_probing", "high", "pp:3b", user_id=3)
        run(conn2)
        row = last_response(conn2, boom)
        check("suspend: a pause that raises is reported as failed",
              row["status"] == "failed" and "raised" in row["detail"])
    finally:
        soc_response._pause_user = fake_pause


def section_fix():
    conn = fresh()
    alert, scan_id, vuln_id = vuln_alert(conn, "CVE-2011-0001")
    run(conn)
    row = last_response(conn, alert)
    check("fix: monitor mode only records what it would request",
          row["status"] == "simulated" and Stubs.remediate_calls == [])
    soc_response.set_mode(conn, "active", "test")
    run(conn)
    row = last_response(conn, alert)
    check("fix: active mode requests the fix", row["status"] == "executed" and "applied" in row["detail"])
    check("fix: the request uses the stored scan, vulnerability, CVE and target",
          Stubs.remediate_calls == [(scan_id, vuln_id, "CVE-2011-0001", "10.0.0.5")])
    run(conn)
    check("fix: a handled alert is not requested again", len(Stubs.remediate_calls) == 1)

    Stubs.outcome = {"status": "failed", "message": "ssh error"}
    failed_alert, _, _ = vuln_alert(conn, "CVE-2012-0002")
    run(conn)
    check("fix: a failed fix is recorded as failed", last_response(conn, failed_alert)["status"] == "failed")
    run(conn)
    check("fix: a failed request is not retried inside the cooldown", len(Stubs.remediate_calls) == 2)
    conn.execute("UPDATE soc_response_log SET created_at = datetime('now', '-2 hours')")
    conn.commit()
    Stubs.outcome = {"status": "applied", "message": "Fix applied"}
    run(conn)
    check("fix: after the cooldown the request is retried",
          last_response(conn, failed_alert)["status"] == "executed" and len(Stubs.remediate_calls) == 3)

    pending_alert, _, _ = vuln_alert(conn, "CVE-2013-0003")
    Stubs.outcome = {"status": "pending_approval", "message": "awaiting approval"}
    run(conn)
    row = last_response(conn, pending_alert)
    check("fix: a risky fix waiting for approval is recorded as executed",
          row["status"] == "executed" and "pending_approval" in row["detail"])
    dry_alert, _, _ = vuln_alert(conn, "CVE-2013-0004")
    Stubs.outcome = {"status": "dry_run", "message": "would apply"}
    run(conn)
    row = last_response(conn, dry_alert)
    check("fix: a dry run is recorded as executed", row["status"] == "executed" and "dry_run" in row["detail"])

    def blocked_case(setup=None, **kwargs):
        case_conn = fresh()
        soc_response.set_mode(case_conn, "active", "test")
        if setup:
            setup(case_conn)
        case_alert, _, _ = vuln_alert(case_conn, "CVE-2014-0005", **kwargs)
        run(case_conn)
        return last_response(case_conn, case_alert)

    def set_platform_host(case_conn):
        Stubs.platform_host = True

    def set_not_whitelisted(case_conn):
        Stubs.whitelisted = False

    def set_kill(case_conn):
        case_conn.execute("UPDATE platform_settings SET kill_switch_active = 1")
        case_conn.commit()

    row = blocked_case(set_platform_host)
    check("fix: the platform host is never touched",
          row["status"] == "blocked" and "platform host" in row["detail"] and Stubs.remediate_calls == [])
    row = blocked_case(set_not_whitelisted)
    check("fix: a target outside the whitelist is never touched",
          row["status"] == "blocked" and "whitelisted" in row["detail"] and Stubs.remediate_calls == [])
    row = blocked_case(set_kill)
    check("fix: the kill switch blocks the request",
          row["status"] == "blocked" and "kill switch" in row["detail"] and Stubs.remediate_calls == [])
    row = blocked_case(None, with_scan=False)
    check("fix: an alert without a scan is blocked", row["status"] == "blocked" and Stubs.remediate_calls == [])
    row = blocked_case(None, with_vuln=False)
    check("fix: a missing vulnerability record is blocked",
          row["status"] == "blocked" and "not found" in row["detail"])
    row = blocked_case(None, key="new_vulnerability:10.0.0.5:oops")
    check("fix: an alert without a CVE identifier is blocked",
          row["status"] == "blocked" and "CVE" in row["detail"])

    conn = fresh()
    soc_response.set_mode(conn, "active", "test")
    bad, _, _ = vuln_alert(conn, "CVE-2020-0001")
    good, _, _ = vuln_alert(conn, "CVE-2020-0002")
    run(conn)
    row = last_response(conn, bad)
    check("fix: a crash in one request is recorded as failed",
          row["status"] == "failed" and "simulated failure" in row["detail"])
    check("fix: the next alert is still processed", last_response(conn, good)["status"] == "executed")


def section_misc():
    conn = fresh()
    summary = run(conn)
    check("misc: the sweep summary has the expected fields",
          {"mode", "alerts", "notified", "executed", "simulated", "blocked", "failed", "busy"} <= set(summary))
    soc_response._SWEEP_LOCK.acquire()
    try:
        busy = soc_response.sweep(conn)
    finally:
        soc_response._SWEEP_LOCK.release()
    check("misc: a sweep that is already running is not started twice",
          busy["busy"] is True and busy["alerts"] == 0)

    soc_engine.RESPONSE_ENABLED = False
    try:
        disabled = soc_engine.sweep_responses(conn)
    finally:
        soc_engine.RESPONSE_ENABLED = True
    check("misc: the response sweep can be switched off", disabled is None)

    def raising(connection):
        raise RuntimeError("boom")

    saved_sweep = soc_response.sweep
    soc_response.sweep = raising
    logging.disable(logging.CRITICAL)
    try:
        crashed = soc_engine.sweep_responses(conn)
    finally:
        soc_response.sweep = saved_sweep
        logging.disable(logging.NOTSET)
    check("misc: a failing sweep never raises into the caller", crashed is None)
    real = quiet(soc_engine.sweep_responses, conn)
    check("misc: sweep_responses runs the playbooks when enabled",
          isinstance(real, dict) and real["mode"] == "monitor")

    calls = []
    saved = (soc_engine._connect, soc_engine.sweep_responses)
    scan_conn = make_conn()
    scan_conn.execute("INSERT INTO scans (id, target_ip, status) VALUES (1, '10.0.0.9', 'completed')")
    scan_conn.commit()
    soc_engine._connect = lambda: scan_conn
    soc_engine.sweep_responses = lambda c: calls.append(c)
    try:
        result = soc_engine.analyze_scan_standalone(1)
    finally:
        soc_engine._connect, soc_engine.sweep_responses = saved
    check("misc: analysing a scan runs the response sweep afterwards", len(calls) == 1)
    check("misc: the analysis result is returned unchanged", result["status"] == "baseline_created")

    playbooks = soc_response.describe_playbooks()
    check("misc: the playbooks are described for the dashboard",
          len(playbooks) == 3 and all({"rule_id", "action", "summary"} <= set(p) for p in playbooks))

    conn = fresh()
    alert = add_alert(conn, "privilege_probing", "high", "pp:ra", user_id=2, title="Listing alert")
    soc_response._log(conn, alert, "suspend_account", "simulated", "monitor", "first")
    soc_response._log(conn, alert, "suspend_account", "blocked", "monitor", "second")
    actions = soc_response.recent_actions(conn, 10)
    check("misc: recent actions are listed newest first with the alert title",
          len(actions) == 2 and actions[0]["detail"] == "second" and actions[0]["alert_title"] == "Listing alert")


def section_api():
    ADMIN, SENIOR_D, JUNIOR_D, SENIOR_O = 1, 2, 3, 5
    tmp = tempfile.mkdtemp(prefix="soc_response_api_")
    path = os.path.join(tmp, "api.db")
    audit = []

    def factory():
        connection = sqlite3.connect(path)
        connection.row_factory = sqlite3.Row
        return connection

    def record(event_type, reason):
        audit.append((event_type, reason))

    saved = (rbac.get_connection, rbac.audit_event, soc_api.get_connection, soc_api.audit_event,
             soc_api._schema_ready, soc_engine.sweep_responses)
    rbac.get_connection = factory
    rbac.audit_event = record
    soc_api.get_connection = factory
    soc_api.audit_event = record
    soc_api._schema_ready = False
    try:
        setup = factory()
        setup.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, full_name TEXT, email TEXT, role TEXT,
            is_admin INTEGER NOT NULL DEFAULT 0, account_status TEXT NOT NULL DEFAULT 'active',
            email_verified INTEGER NOT NULL DEFAULT 1, must_change_password INTEGER NOT NULL DEFAULT 0,
            manager_id INTEGER);
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, user_id INTEGER,
            target TEXT, decision TEXT, reason TEXT, decided_by TEXT NOT NULL DEFAULT 'system',
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
        INSERT INTO users (id, full_name, email, role, is_admin) VALUES (1, 'Admin', 'admin@example.test', 'admin', 1);
        INSERT INTO users (id, full_name, email, role, is_admin) VALUES (2, 'Senior Blue', 'senior.d@example.test', 'senior_defensive', 0);
        INSERT INTO users (id, full_name, email, role, is_admin) VALUES (3, 'Junior Blue', 'junior.d@example.test', 'junior_defensive', 0);
        INSERT INTO users (id, full_name, email, role, is_admin) VALUES (5, 'Senior Red', 'senior.o@example.test', 'senior_offensive', 0);
        """)
        setup.commit()
        setup.close()

        app = Flask(__name__)
        app.secret_key = "unit-test-secret"
        app.register_blueprint(soc_api.soc_bp)

        def as_user(uid):
            client = app.test_client()
            with client.session_transaction() as sess:
                sess["user_id"] = uid
            return client

        url = "/api/soc/response"
        mode_url = "/api/soc/response/mode"
        check("api: an anonymous request is rejected", app.test_client().get(url).status_code == 401)
        check("api: Red Team is rejected", as_user(SENIOR_O).get(url).status_code == 403)
        resp = as_user(JUNIOR_D).get(url)
        data = resp.get_json() if resp.status_code == 200 else {}
        check("api: a Blue Team junior can read the response overview",
              resp.status_code == 200 and data.get("mode") == "monitor")
        check("api: the playbooks are listed", len(data.get("playbooks", [])) == 3)
        check("api: no automatic action has happened yet", data.get("actions") == [])
        check("api: a junior cannot change the mode",
              as_user(JUNIOR_D).post(mode_url, json={"mode": "active"}).status_code == 403)
        check("api: a senior defensive analyst cannot change the mode",
              as_user(SENIOR_D).post(mode_url, json={"mode": "active"}).status_code == 403)
        check("api: Red Team cannot change the mode",
              as_user(SENIOR_O).post(mode_url, json={"mode": "active"}).status_code == 403)
        resp = as_user(ADMIN).post(mode_url, json={"mode": "active"})
        check("api: the administrator switches to active mode",
              resp.status_code == 200 and resp.get_json().get("mode") == "active")
        check("api: the new mode is stored", as_user(JUNIOR_D).get(url).get_json().get("mode") == "active")
        check("api: an unknown mode is rejected",
              as_user(ADMIN).post(mode_url, json={"mode": "turbo"}).status_code == 400)
        check("api: a missing mode is rejected", as_user(ADMIN).post(mode_url, json={}).status_code == 400)
        check("api: a body that is not JSON is rejected",
              as_user(ADMIN).post(mode_url, data="nope", content_type="text/plain").status_code == 400)
        os.environ["AUTOPWN_API_KEY"] = "unit-test-key-0123456789"
        try:
            resp = app.test_client().post(mode_url, json={"mode": "monitor"},
                                          headers={"X-API-Key": "unit-test-key-0123456789"})
        finally:
            os.environ.pop("AUTOPWN_API_KEY", None)
        check("api: an API key cannot change the mode", resp.status_code == 403)
        check("api: the mode change is written to the audit log",
              any(event[0] == "soc_response_mode_changed" for event in audit))

        soc_engine.sweep_responses = lambda connection: {"mode": "monitor", "alerts": 0}
        resp = as_user(SENIOR_D).post("/api/soc/detect", json={})
        body = resp.get_json() if resp.status_code == 200 else {}
        check("api: a detection run also returns the response sweep summary",
              resp.status_code == 200 and body.get("responses", {}).get("mode") == "monitor")
        soc_engine.sweep_responses = lambda connection: None
        resp = as_user(SENIOR_D).post("/api/soc/detect", json={})
        body = resp.get_json() if resp.status_code == 200 else {"responses": True}
        check("api: without a sweep summary the detection result is unchanged",
              resp.status_code == 200 and "responses" not in body)

        db = factory()
        soc_engine.ensure_schema(db)
        alert_id, _ = soc_engine.raise_alert(db, "privilege_probing", "Alert for listing", "high", "pp:api", user_id=2)
        soc_response.ensure_schema(db)
        soc_response._log(db, alert_id, "suspend_account", "simulated", "monitor", "would suspend")
        db.close()
        actions = as_user(JUNIOR_D).get(url).get_json().get("actions", [])
        check("api: recent actions show the alert title and status",
              len(actions) == 1 and actions[0]["alert_title"] == "Alert for listing"
              and actions[0]["status"] == "simulated")
    finally:
        (rbac.get_connection, rbac.audit_event, soc_api.get_connection, soc_api.audit_event,
         soc_api._schema_ready, soc_engine.sweep_responses) = saved
        os.environ.pop("AUTOPWN_API_KEY", None)
        shutil.rmtree(tmp, ignore_errors=True)


try:
    for section in (section_mode, section_notify, section_suspend, section_fix, section_misc, section_api):
        guarded(section)
finally:
    for key, value in SAVED_ENV.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
