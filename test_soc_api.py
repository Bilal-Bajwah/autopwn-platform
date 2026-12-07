import os
import shutil
import sqlite3
import sys
import tempfile
import traceback

from flask import Flask

import rbac
import soc_api
import soc_engine

soc_engine.AUDIT_ENABLED = False
soc_engine.RESPONSE_ENABLED = False

passed = 0
failed = 0
TMP = tempfile.mkdtemp(prefix="soc_api_test_")
DB_PATH = os.path.join(TMP, "test.db")
AUDIT = []
STATE = {}

ADMIN, SENIOR_D, JUNIOR_D, JUNIOR_D2, SENIOR_O, JUNIOR_O, SUSPENDED_D = 1, 2, 3, 4, 5, 6, 7
API_KEY_NAME = "AUTOPWN_API_KEY"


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


def factory():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def record_audit(event_type, reason):
    AUDIT.append((event_type, reason))


rbac.get_connection = factory
rbac.audit_event = record_audit
soc_api.get_connection = factory
soc_api.audit_event = record_audit
soc_api._schema_ready = False

app = Flask(__name__)
app.secret_key = "unit-test-secret"
app.register_blueprint(soc_api.soc_bp)


def setup_db():
    conn = factory()
    conn.executescript("""
    CREATE TABLE users (
        id INTEGER PRIMARY KEY, full_name TEXT, email TEXT, role TEXT,
        is_admin INTEGER NOT NULL DEFAULT 0, account_status TEXT NOT NULL DEFAULT 'active',
        email_verified INTEGER NOT NULL DEFAULT 1, must_change_password INTEGER NOT NULL DEFAULT 0,
        manager_id INTEGER);
    CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, user_id INTEGER,
        target TEXT, decision TEXT, reason TEXT, decided_by TEXT NOT NULL DEFAULT 'system',
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target_ip TEXT, status TEXT, user_id INTEGER);
    CREATE TABLE services (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, port INTEGER,
        protocol TEXT, state TEXT, service_name TEXT, product TEXT, version TEXT);
    CREATE TABLE vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
        cve_id TEXT, severity TEXT);
    """)
    users = [
        (1, "Admin", "admin@example.test", "admin", 1, "active"),
        (2, "Senior Blue", "senior.d@example.test", "senior_defensive", 0, "active"),
        (3, "Junior Blue", "junior.d@example.test", "junior_defensive", 0, "active"),
        (4, "Junior Blue Two", "junior.d2@example.test", "junior_defensive", 0, "active"),
        (5, "Senior Red", "senior.o@example.test", "senior_offensive", 0, "active"),
        (6, "Junior Red", "junior.o@example.test", "junior_offensive", 0, "active"),
        (7, "Suspended Blue", "susp.d@example.test", "junior_defensive", 0, "suspended"),
    ]
    for row in users:
        conn.execute(
            "INSERT INTO users (id, full_name, email, role, is_admin, account_status) VALUES (?, ?, ?, ?, ?, ?)",
            row)
    conn.execute("INSERT INTO scans (id, target_ip, status, user_id) VALUES (1, '10.0.0.5', 'completed', 1)")
    conn.execute("INSERT INTO scans (id, target_ip, status, user_id) VALUES (2, '10.0.0.6', 'running', 1)")
    conn.execute("INSERT INTO services (scan_id, port, protocol, state, service_name, product, version) "
                 "VALUES (1, 22, 'tcp', 'open', 'ssh', 'OpenSSH', '4.7')")
    conn.execute("INSERT INTO services (scan_id, port, protocol, state, service_name, product, version) "
                 "VALUES (1, 80, 'tcp', 'open', 'http', 'Apache', '2.2.8')")
    conn.execute("INSERT INTO vulnerabilities (scan_id, cve_id, severity) VALUES (1, 'CVE-2011-0001', 'High')")
    conn.commit()
    conn.close()

    conn = soc_api._connect()
    for rule, title, severity, key in (
        ("new_vulnerability", "Crit alert", "critical", "k:crit"),
        ("new_open_port", "Medium alert", "medium", "k:med"),
        ("service_changed", "Low alert", "low", "k:low"),
        ("new_open_port", "High alert", "high", "k:high"),
    ):
        soc_engine.raise_alert(conn, rule, title, severity, key, target="10.0.0.5")
    conn.close()


def client_for(uid):
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = uid
    return client


def get(uid, url):
    return client_for(uid).get(url)


def patch(uid, url, body):
    return client_for(uid).patch(url, json=body)


def post(uid, url, body):
    return client_for(uid).post(url, json=body)


def alert(uid, alert_id):
    return get(uid, "/api/soc/alerts/%d" % alert_id).get_json()


def section_access():
    check("access: anonymous request is rejected", app.test_client().get("/api/soc/alerts").status_code == 401)
    check("access: Red Team junior is rejected", get(JUNIOR_O, "/api/soc/alerts").status_code == 403)
    check("access: Red Team senior is rejected", get(SENIOR_O, "/api/soc/alerts").status_code == 403)
    check("access: Blue Team junior is allowed", get(JUNIOR_D, "/api/soc/alerts").status_code == 200)
    check("access: Blue Team senior is allowed", get(SENIOR_D, "/api/soc/alerts").status_code == 200)
    check("access: administrator is allowed", get(ADMIN, "/api/soc/alerts").status_code == 200)
    check("access: suspended Blue Team account is rejected", get(SUSPENDED_D, "/api/soc/alerts").status_code == 403)
    os.environ[API_KEY_NAME] = "unit-test-key-0123456789"
    try:
        resp = app.test_client().get("/api/soc/alerts", headers={"X-API-Key": "unit-test-key-0123456789"})
    finally:
        os.environ.pop(API_KEY_NAME, None)
    check("access: an API key is not accepted", resp.status_code == 403)
    check("access: a forbidden attempt is written to the audit log",
          any(event[0] == "unauthorized_role_attempt" for event in AUDIT))


def section_listing():
    rows = get(JUNIOR_D, "/api/soc/alerts").get_json()
    check("listing: returns the four alerts", len(rows) == 4)
    check("listing: ordered by severity", [r["severity"] for r in rows] == ["critical", "high", "medium", "low"])
    check("listing: status filter", len(get(JUNIOR_D, "/api/soc/alerts?status=new").get_json()) == 4)
    check("listing: severity filter", len(get(JUNIOR_D, "/api/soc/alerts?severity=low").get_json()) == 1)
    check("listing: open filter", len(get(JUNIOR_D, "/api/soc/alerts?status=open").get_json()) == 4)
    check("listing: resolved filter is empty", len(get(JUNIOR_D, "/api/soc/alerts?status=resolved").get_json()) == 0)
    check("listing: unknown status is rejected", get(JUNIOR_D, "/api/soc/alerts?status=bogus").status_code == 400)
    check("listing: unknown severity is rejected", get(JUNIOR_D, "/api/soc/alerts?severity=bogus").status_code == 400)
    check("listing: limit is honoured", len(get(JUNIOR_D, "/api/soc/alerts?limit=2").get_json()) == 2)
    summary = get(JUNIOR_D, "/api/soc/summary").get_json()
    check("summary: open total", summary["open_total"] == 4)
    check("summary: critical count", summary["open_by_severity"]["critical"] == 1)
    check("summary: new in the last 24 hours", summary["new_last_24h"] == 4)
    check("summary: no baselines yet", summary["baselines"] == 0)
    detail = alert(JUNIOR_D, 1)
    check("detail: returns the alert with an empty note list", detail["title"] == "Crit alert" and detail["notes"] == [])
    check("detail: unknown alert is 404", get(JUNIOR_D, "/api/soc/alerts/9999").status_code == 404)


def section_workflow():
    url = "/api/soc/alerts/2"
    check("workflow: junior takes a new alert", patch(JUNIOR_D, url, {"status": "investigating"}).status_code == 200)
    taken = alert(JUNIOR_D, 2)
    check("workflow: taking an alert assigns it to the junior",
          taken["status"] == "investigating" and taken["assigned_to"] == JUNIOR_D)
    check("workflow: junior cannot resolve",
          patch(JUNIOR_D, url, {"status": "resolved", "note": "Fixed by junior"}).status_code == 403)
    check("workflow: junior cannot mark a false positive",
          patch(JUNIOR_D, "/api/soc/alerts/3", {"status": "false_positive", "note": "Looks harmless"}).status_code == 403)
    check("workflow: junior cannot assign",
          patch(JUNIOR_D, "/api/soc/alerts/3", {"assigned_to": JUNIOR_D}).status_code == 403)
    check("workflow: a change that changes nothing is rejected",
          patch(JUNIOR_D2, url, {"status": "investigating"}).status_code == 400)
    check("workflow: closing without a note is rejected",
          patch(SENIOR_D, url, {"status": "resolved"}).status_code == 400)
    check("workflow: closing with a short note is rejected",
          patch(SENIOR_D, url, {"status": "resolved", "note": "ab"}).status_code == 400)
    check("workflow: senior closes with a note",
          patch(SENIOR_D, url, {"status": "resolved", "note": "Patched and verified"}).status_code == 200)
    closed = alert(SENIOR_D, 2)
    check("workflow: closing sets resolved_at", closed["status"] == "resolved" and closed["resolved_at"] is not None)
    check("workflow: the closing note is stored", len(closed["notes"]) == 1)
    check("workflow: junior cannot reopen", patch(JUNIOR_D, url, {"status": "investigating"}).status_code == 403)
    check("workflow: senior reopens", patch(SENIOR_D, url, {"status": "investigating"}).status_code == 200)
    reopened = alert(SENIOR_D, 2)
    check("workflow: reopening clears resolved_at",
          reopened["status"] == "investigating" and reopened["resolved_at"] is None)
    check("workflow: reopening keeps the assignee", reopened["assigned_to"] == JUNIOR_D)
    check("workflow: unknown status is rejected", patch(SENIOR_D, url, {"status": "closed"}).status_code == 400)
    check("workflow: unknown field is rejected", patch(SENIOR_D, url, {"severity": "low"}).status_code == 400)
    check("workflow: a body that is not JSON is rejected",
          client_for(SENIOR_D).patch(url, data="not json", content_type="text/plain").status_code == 400)
    check("workflow: an empty object is rejected", patch(SENIOR_D, url, {}).status_code == 400)
    check("workflow: senior marks a false positive",
          patch(SENIOR_D, "/api/soc/alerts/3", {"status": "false_positive", "note": "Benign scanner host"}).status_code == 200)
    check("workflow: false positive cannot jump to resolved",
          patch(SENIOR_D, "/api/soc/alerts/3", {"status": "resolved", "note": "Trying to resolve"}).status_code == 400)
    check("workflow: unknown alert is 404", patch(SENIOR_D, "/api/soc/alerts/9999", {"status": "investigating"}).status_code == 404)


def section_notes():
    url = "/api/soc/alerts/4/notes"
    check("notes: junior adds a note", post(JUNIOR_D, url, {"note": "Looking into this now"}).status_code == 201)
    check("notes: the note appears on the alert", len(alert(JUNIOR_D, 4)["notes"]) == 1)
    check("notes: a short note is rejected", post(JUNIOR_D, url, {"note": "no"}).status_code == 400)
    check("notes: a missing note is rejected", post(JUNIOR_D, url, {}).status_code == 400)
    check("notes: Red Team is rejected", post(JUNIOR_O, url, {"note": "Red Team note"}).status_code == 403)
    check("notes: unknown alert is 404", post(JUNIOR_D, "/api/soc/alerts/9999/notes", {"note": "Some note"}).status_code == 404)


def section_assign():
    url = "/api/soc/alerts/4"
    ok = patch(SENIOR_D, url, {"assigned_to": JUNIOR_D2})
    check("assign: senior assigns an analyst", ok.status_code == 200 and alert(SENIOR_D, 4)["assigned_to"] == JUNIOR_D2)
    check("assign: a Red Team user cannot be the assignee", patch(SENIOR_D, url, {"assigned_to": JUNIOR_O}).status_code == 400)
    check("assign: a suspended user cannot be the assignee", patch(SENIOR_D, url, {"assigned_to": SUSPENDED_D}).status_code == 400)
    check("assign: an unknown user cannot be the assignee", patch(SENIOR_D, url, {"assigned_to": 9999}).status_code == 400)
    check("assign: a non-integer assignee is rejected", patch(SENIOR_D, url, {"assigned_to": "abc"}).status_code == 400)
    check("assign: a boolean assignee is rejected", patch(SENIOR_D, url, {"assigned_to": True}).status_code == 400)
    check("assign: the administrator can be the assignee", patch(SENIOR_D, url, {"assigned_to": ADMIN}).status_code == 200)
    cleared = patch(SENIOR_D, url, {"assigned_to": None})
    check("assign: an alert can be unassigned", cleared.status_code == 200 and alert(SENIOR_D, 4)["assigned_to"] is None)


def section_conflict():
    url = "/api/soc/alerts/1"
    check("conflict: senior closes the critical alert",
          patch(SENIOR_D, url, {"status": "resolved", "note": "Accepted risk for the lab"}).status_code == 200)
    conn = soc_api._connect()
    try:
        new_id, created = soc_engine.raise_alert(conn, "new_vulnerability", "Crit again", "critical", "k:crit", target="10.0.0.5")
    finally:
        conn.close()
    STATE["conflict_alert"] = new_id
    check("conflict: the same key raises a fresh alert once the old one is closed", created is True)
    check("conflict: reopening is blocked while a twin alert is open",
          patch(SENIOR_D, url, {"status": "investigating"}).status_code == 409)
    check("conflict: the blocked alert is unchanged", alert(SENIOR_D, 1)["status"] == "resolved")


def section_admin():
    url = "/api/soc/alerts/%d" % STATE["conflict_alert"]
    check("admin: administrator takes an alert", patch(ADMIN, url, {"status": "investigating"}).status_code == 200)
    taken = alert(ADMIN, STATE["conflict_alert"])
    check("admin: the administrator becomes the assignee", taken["assigned_to"] == ADMIN)
    check("admin: administrator closes with a note",
          patch(ADMIN, url, {"status": "resolved", "note": "Handled by the administrator"}).status_code == 200)


def section_detect():
    check("detect: junior cannot run detection", post(JUNIOR_D, "/api/soc/detect", {}).status_code == 403)
    check("detect: Red Team cannot run detection", post(SENIOR_O, "/api/soc/detect", {}).status_code == 403)
    resp = post(SENIOR_D, "/api/soc/detect", {})
    check("detect: senior runs detection", resp.status_code == 200 and "new_alerts" in resp.get_json())
    check("detect: administrator runs detection", post(ADMIN, "/api/soc/detect", {"window_minutes": 30}).status_code == 200)
    check("detect: a zero window is rejected", post(SENIOR_D, "/api/soc/detect", {"window_minutes": 0}).status_code == 400)
    check("detect: a text window is rejected", post(SENIOR_D, "/api/soc/detect", {"window_minutes": "10"}).status_code == 400)
    check("detect: a huge window is rejected", post(SENIOR_D, "/api/soc/detect", {"window_minutes": 99999}).status_code == 400)


def section_baseline():
    url = "/api/soc/baseline"
    check("baseline: junior cannot accept a baseline", post(JUNIOR_D, url, {"scan_id": 1}).status_code == 403)
    check("baseline: a missing scan id is rejected", post(SENIOR_D, url, {}).status_code == 400)
    check("baseline: a text scan id is rejected", post(SENIOR_D, url, {"scan_id": "1"}).status_code == 400)
    check("baseline: an unknown scan is 404", post(SENIOR_D, url, {"scan_id": 999}).status_code == 404)
    check("baseline: a scan that is not completed is rejected", post(SENIOR_D, url, {"scan_id": 2}).status_code == 400)
    check("baseline: senior accepts a completed scan", post(SENIOR_D, url, {"scan_id": 1}).status_code == 200)
    conn = factory()
    try:
        row = conn.execute("SELECT set_by FROM asset_baseline WHERE target_ip = '10.0.0.5'").fetchone()
    finally:
        conn.close()
    check("baseline: the approving analyst is recorded", row is not None and row["set_by"] == "senior.d@example.test")
    listed = get(JUNIOR_D, "/api/soc/baselines")
    data = listed.get_json() if listed.status_code == 200 else []
    check("baseline: junior can read the baselines",
          len(data) == 1 and data[0]["ports"] == 2 and data[0]["cves"] == 1)
    check("baseline: the summary counts it", get(JUNIOR_D, "/api/soc/summary").get_json()["baselines"] == 1)


def section_audit():
    names = {event[0] for event in AUDIT}
    needed = {"soc_alert_updated", "soc_alert_note_added", "soc_detection_run", "soc_baseline_set"}
    check("audit: every kind of SOC change is written to the audit log", needed <= names)


try:
    setup_db()
    for section in (section_access, section_listing, section_workflow, section_notes, section_assign,
                    section_conflict, section_admin, section_detect, section_baseline, section_audit):
        guarded(section)
finally:
    os.environ.pop(API_KEY_NAME, None)
    shutil.rmtree(TMP, ignore_errors=True)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
