#!/usr/bin/env python3
"""Tests for Part 6: SOC reports (statistics API, CSV export, wiring, chart code run in Node)."""
import csv
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import traceback
from datetime import date, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(HERE)

from flask import Flask

import rbac
import soc_api
import soc_engine
import soc_response

soc_engine.AUDIT_ENABLED = False
soc_engine.RESPONSE_ENABLED = False

passed = 0
failed = 0
TMP = tempfile.mkdtemp(prefix="soc_reports_test_")
DB_PATH = os.path.join(TMP, "test.db")
AUDIT = []

ADMIN, SENIOR_D, JUNIOR_D, JUNIOR_D2, SENIOR_O, JUNIOR_O, SUSPENDED_D = 1, 2, 3, 4, 5, 6, 7
HTML_FILE = os.path.join("templates", "index.html")
JS_START = "/* ---- SOC reports: start ---- */"
JS_END = "/* ---- SOC reports: end ---- */"
SOC_START = "/* ---------------- SOC ---------------- */"
SOC_END = "/* ---------------- Target requests and whitelist ---------------- */"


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
    conn.commit()
    conn.close()

    conn = soc_api._connect()
    soc_response.ensure_schema(conn)
    alerts = [
        ("brute_force", "Failed logins A", "critical", "new", "10.0.0.5", "k:a", "-1 days", None),
        ("new_open_port", "Open port B", "high", "resolved", "10.0.0.5", "k:b", "-2 days", "+2 hours"),
        ("new_open_port", "Open port C", "medium", "false_positive", "10.0.0.6", "k:c", "-10 days", "+1 hours"),
        ("new_vulnerability", "Old vulnerability D", "low", "resolved", "10.0.0.7", "k:d", "-40 days", "+5 hours"),
        ("privilege_probing", '=HYPERLINK("http://example.test","click")', "critical", "new", "+1234", "k:e",
         "-0 days", None),
    ]
    for rule, title, severity, status, target, key, offset, resolve in alerts:
        conn.execute(
            "INSERT INTO soc_alerts (rule_id, title, severity, status, target, dedup_key, occurrences, "
            "first_seen, last_seen, resolved_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now', ?), "
            "datetime('now', ?), CASE WHEN ? IS NULL THEN NULL ELSE datetime('now', ?, ?) END)",
            (rule, title, severity, status, target, key, offset, offset, resolve, offset, resolve))
    for alert_id, action, status, offset in (
            (1, "suspend_account", "simulated", "-1 days"),
            (2, "request_fix", "blocked", "-2 days"),
            (1, "suspend_account", "executed", "-50 days")):
        conn.execute(
            "INSERT INTO soc_response_log (alert_id, action, status, mode, detail, created_at) "
            "VALUES (?, ?, ?, 'monitor', 'test', datetime('now', ?))",
            (alert_id, action, status, offset))
    conn.commit()
    conn.close()


def client_for(uid):
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = uid
    return client


def get(uid, url):
    return client_for(uid).get(url)


def alert_count():
    conn = factory()
    try:
        return conn.execute("SELECT COUNT(*) FROM soc_alerts").fetchone()[0]
    finally:
        conn.close()


def read(path):
    with open(path) as handle:
        return handle.read()


def section_access():
    for url in ("/api/soc/report", "/api/soc/report.csv"):
        check("access %s: anonymous request is rejected" % url, app.test_client().get(url).status_code == 401)
        check("access %s: Red Team junior is rejected" % url, get(JUNIOR_O, url).status_code == 403)
        check("access %s: Red Team senior is rejected" % url, get(SENIOR_O, url).status_code == 403)
        check("access %s: Blue Team junior is allowed" % url, get(JUNIOR_D, url).status_code == 200)
        check("access %s: Blue Team senior is allowed" % url, get(SENIOR_D, url).status_code == 200)
        check("access %s: administrator is allowed" % url, get(ADMIN, url).status_code == 200)
    check("access: the report cannot be changed with POST", client_for(ADMIN).post("/api/soc/report").status_code == 405)


def section_period():
    for bad in ("5", "abc", "-1", "0", "999", "30.5"):
        for url in ("/api/soc/report", "/api/soc/report.csv"):
            check("period: %s days=%s is refused" % (url, bad), get(ADMIN, url + "?days=" + bad).status_code == 400)
    check("period: the default is 30 days", get(ADMIN, "/api/soc/report").get_json()["days"] == 30)
    check("period: 7 days is accepted", get(ADMIN, "/api/soc/report?days=7").status_code == 200)
    check("period: 90 days is accepted", get(ADMIN, "/api/soc/report?days=90").status_code == 200)


def section_numbers():
    response = get(ADMIN, "/api/soc/report?days=30")
    data = response.get_json()
    check("report: the answer is not cached", "no-store" in response.headers.get("Cache-Control", ""))
    wanted = {"days", "generated_at", "totals", "by_severity", "by_status", "by_rule", "top_targets", "daily",
              "false_positive_rate", "avg_resolve_hours", "resolved_count", "responses"}
    check("report: every expected field is present", wanted <= set(data))
    check("report 30d: four alerts fall in the period", data["totals"]["alerts"] == 4)
    check("report 30d: two of them are still open", data["totals"]["open"] == 2)
    check("report 30d: severity counts", data["by_severity"] == {"low": 0, "medium": 1, "high": 1, "critical": 2})
    check("report 30d: status counts", data["by_status"] == {"new": 2, "investigating": 0, "resolved": 1, "false_positive": 1})
    check("report 30d: the busiest rule comes first", data["by_rule"][0] == {"rule_id": "new_open_port", "count": 2})
    check("report 30d: three rules are listed", len(data["by_rule"]) == 3)
    check("report 30d: the busiest target comes first", data["top_targets"][0] == {"target": "10.0.0.5", "count": 2})
    check("report 30d: the false positive rate", data["false_positive_rate"] == 50.0)
    check("report 30d: the average time to resolve", data["avg_resolve_hours"] == 2.0)
    check("report 30d: one resolved alert counted", data["resolved_count"] == 1)
    daily = data["daily"]
    check("report 30d: one entry per calendar day", len(daily) == 30)
    check("report 30d: the days are consecutive and end today",
          daily[-1]["date"] == date.today().isoformat() or daily[-1]["date"] == (date.today() + timedelta(days=1)).isoformat()
          or daily[-1]["date"] == (date.today() - timedelta(days=1)).isoformat())
    check("report 30d: the daily counts add up to the total", sum(p["count"] for p in daily) == data["totals"]["alerts"])
    check("report 30d: the newest alerts are on the last three days",
          [p["count"] for p in daily[-3:]] == [1, 1, 1])
    responses = data["responses"]
    check("report 30d: two automatic actions in the period", responses["total"] == 2)
    check("report 30d: action results", responses["by_status"] == {"executed": 0, "simulated": 1, "blocked": 1, "failed": 0})
    check("report 30d: actions by type", sorted(item["action"] for item in responses["by_action"]) == ["request_fix", "suspend_account"])

    week = get(ADMIN, "/api/soc/report?days=7").get_json()
    check("report 7d: three alerts", week["totals"]["alerts"] == 3)
    check("report 7d: seven daily entries", len(week["daily"]) == 7)
    check("report 7d: no false positives yet", week["false_positive_rate"] == 0.0)

    quarter = get(ADMIN, "/api/soc/report?days=90").get_json()
    check("report 90d: five alerts", quarter["totals"]["alerts"] == 5)
    check("report 90d: average of the two resolved alerts", quarter["avg_resolve_hours"] == 3.5)
    check("report 90d: false positive rate over closed alerts", quarter["false_positive_rate"] == 33.3)
    check("report 90d: the old automatic action is included", quarter["responses"]["total"] == 3)


def section_csv():
    response = get(ADMIN, "/api/soc/report.csv?days=30")
    disposition = response.headers.get("Content-Disposition", "")
    check("csv: the export succeeds", response.status_code == 200)
    check("csv: it is sent as a text/csv download",
          response.headers.get("Content-Type", "").startswith("text/csv") and "attachment" in disposition)
    check("csv: the file name carries the period", "soc_alerts_30d.csv" in disposition)
    check("csv: it is not cached", "no-store" in response.headers.get("Cache-Control", ""))
    rows = list(csv.reader(io.StringIO(response.get_data(as_text=True))))
    header, body = rows[0], rows[1:]
    check("csv: the header row has 12 columns", len(header) == 12)
    check("csv: the header names the key fields", "Severity" in header and "Title" in header and "Target" in header)
    check("csv: one row per alert of the period", len(body) == 4)
    title_index = header.index("Title")
    target_index = header.index("Target")
    check("csv: a title that starts with an equals sign is neutralised",
          any(row[title_index].startswith("'=HYPERLINK") for row in body))
    check("csv: a target that starts with a plus sign is neutralised",
          any(row[target_index] == "'+1234" for row in body))
    dangerous = [cell for row in body for cell in row if cell.startswith(("=", "+", "-", "@"))]
    check("csv: no cell starts with a formula character", not dangerous)
    check("csv: the newest alert is first", body[0][title_index].startswith("'=HYPERLINK"))
    week = list(csv.reader(io.StringIO(get(ADMIN, "/api/soc/report.csv?days=7").get_data(as_text=True))))
    check("csv 7d: three rows", len(week) - 1 == 3)
    check("csv: the safe helper leaves normal text alone", soc_api._csv_safe("Open port B") == "Open port B")
    check("csv: the safe helper handles empty values", soc_api._csv_safe(None) == "")
    check("csv: the safe helper keeps numbers", soc_api._csv_safe(7) == 7)
    for prefix in ("=", "+", "-", "@"):
        check("csv: the safe helper blocks " + prefix, soc_api._csv_safe(prefix + "cmd") == "'" + prefix + "cmd")


def section_readonly():
    before = alert_count()
    for url in ("/api/soc/report?days=7", "/api/soc/report?days=30", "/api/soc/report?days=90",
                "/api/soc/report.csv?days=30"):
        get(ADMIN, url)
    check("read-only: the reports do not change any alert", alert_count() == before)


def section_wiring():
    html = read(HTML_FILE)
    api_src = read("soc_api.py")
    ids = ("socRepDays", "socRepRefresh", "socRepCsv", "socRepNote", "repTotal", "repOpen", "repFp", "repMttr",
           "repResp", "socRepTrend", "socRepSev", "socRepStatus", "socRepRules", "socRepTargets",
           "socRepOutcome", "socRepActions")
    for item in ids:
        check("markup: element %s exists once" % item, html.count('id="%s"' % item) == 1)
    soc_start = html.find(SOC_START)
    soc_end = html.find(SOC_END)
    start = html.find(JS_START)
    end = html.find(JS_END)
    check("wiring: the report code sits inside the SOC code block", 0 <= soc_start < start < end < soc_end)
    for name in ("drawSocBars", "drawSocTrend", "renderSocReport", "loadSocReport"):
        check("wiring: %s is defined once" % name, html.count("function " + name) == 1)
    load_soc = html[html.find("async function loadSoc()"):html.find("async function socAction")]
    check("wiring: opening the SOC tab loads the report", "loadSocReport();" in load_soc)
    check("wiring: logout clears the charts", "'socRepTrend'" in html and "'socRepActions'" in html)
    block = html[start:end]
    check("safety: the report code never uses innerHTML", "innerHTML" not in block and "insertAdjacentHTML" not in block)
    check("safety: the report code writes text with textContent", "textContent" in block)
    check("style: the report styles are present", "/* autopwn-soc-reports */" in html and ".rep-track" in html)
    check("api: the report route is declared", '"/api/soc/report"' in api_src and '"/api/soc/report.csv"' in api_src)


SAMPLE_DAYS = 30


def sample_report():
    start = date(2026, 10, 23)
    counts = {SAMPLE_DAYS - 1: 2, SAMPLE_DAYS - 2: 1, SAMPLE_DAYS - 3: 1}
    return {
        "days": SAMPLE_DAYS, "generated_at": "2026-11-21 10:00:00",
        "totals": {"alerts": 4, "open": 2},
        "by_severity": {"low": 0, "medium": 1, "high": 1, "critical": 2},
        "by_status": {"new": 2, "investigating": 0, "resolved": 1, "false_positive": 1},
        "by_rule": [{"rule_id": "new_open_port", "count": 2}, {"rule_id": "brute_force", "count": 1},
                    {"rule_id": "privilege_probing", "count": 1}],
        "top_targets": [{"target": "10.0.0.5", "count": 2}, {"target": "10.0.0.6", "count": 1}],
        "daily": [{"date": (start + timedelta(days=i)).isoformat(), "count": counts.get(i, 0)}
                  for i in range(SAMPLE_DAYS)],
        "false_positive_rate": 50.0, "avg_resolve_hours": 2.0, "resolved_count": 1,
        "responses": {"total": 2, "by_status": {"executed": 0, "simulated": 1, "blocked": 1, "failed": 0},
                      "by_action": [{"action": "request_fix", "count": 1}, {"action": "suspend_account", "count": 1}]},
    }


PRELUDE = r"""
function makeEl(tag) {
  const el = { tag: tag, children: [], attrs: {}, style: {}, className: '', textContent: '', value: '', listeners: {} };
  el.append = (...nodes) => { nodes.forEach(n => el.children.push(n)); };
  el.replaceChildren = () => { el.children = []; };
  el.setAttribute = (k, v) => { el.attrs[k] = String(v); };
  el.addEventListener = (name, fn) => { el.listeners[name] = fn; };
  return el;
}
const registry = {};
const $ = id => { if (registry[id] === undefined) registry[id] = makeEl('div'); return registry[id]; };
const document = { createElement: tag => makeEl(tag), createElementNS: (ns, tag) => makeEl(tag) };
const calls = { toast: [], assign: [], paths: [] };
const toast = (msg, kind) => { calls.toast.push(msg); };
const window = { location: { assign: url => { calls.assign.push(url); } } };
let nextReply = { ok: true, data: SAMPLE };
const api = async path => { calls.paths.push(path); return nextReply; };
"""

POSTLUDE = r"""
(async () => {
  $('socRepDays').value = '30';
  await loadSocReport();
  const svg = $('socRepTrend').children[0];
  const poly = svg.children.find(c => c.tag === 'polyline');
  const firstRow = $('socRepSev').children[0];
  const out = {
    total: $('repTotal').textContent, open: $('repOpen').textContent, fp: $('repFp').textContent,
    mttr: $('repMttr').textContent, resp: $('repResp').textContent, note: $('socRepNote').textContent,
    path: calls.paths[0], svgTag: svg.tag, viewBox: svg.attrs.viewBox,
    points: poly.attrs.points.split(' ').length,
    dots: svg.children.filter(c => c.tag === 'circle').length,
    texts: svg.children.filter(c => c.tag === 'text').map(c => c.textContent),
    sevRows: $('socRepSev').children.length,
    sevLabel: firstRow.children[0].textContent,
    sevWidth: firstRow.children[1].children[0].style.width,
    sevClass: firstRow.children[1].children[0].className,
    statusRows: $('socRepStatus').children.length, ruleRows: $('socRepRules').children.length,
    targetRows: $('socRepTargets').children.length, outcomeRows: $('socRepOutcome').children.length,
    actionRows: $('socRepActions').children.length
  };
  drawSocTrend('socRepTrend', SAMPLE.daily.map(p => ({ date: p.date, count: 0 })));
  out.emptyTrend = $('socRepTrend').children[0].tag;
  drawSocBars('socRepRules', [], 'Nothing here.');
  out.emptyBars = $('socRepRules').children[0].textContent;
  $('socRepCsv').listeners.click();
  out.csv = calls.assign[0];
  nextReply = { ok: false, data: { error: 'Report failed.' } };
  await loadSocReport();
  out.toast = calls.toast[0];
  console.log(JSON.stringify(out));
})();
"""


def section_charts():
    node = shutil.which("node")
    if not node:
        print("  [SKIP] node is not installed, so the chart code was not executed")
        return
    html = read(HTML_FILE)
    start = html.find(JS_START)
    end = html.find(JS_END)
    check("charts: the report code block can be extracted", 0 <= start < end)
    if not 0 <= start < end:
        return
    block = html[start:end + len(JS_END)]
    sample = sample_report()
    program = "const SAMPLE = " + json.dumps(sample) + ";\n" + PRELUDE + block + "\n" + POSTLUDE
    path = os.path.join(TMP, "harness.js")
    with open(path, "w") as handle:
        handle.write(program)
    result = subprocess.run([node, path], capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        print(result.stderr[:1500])
    check("charts: the report code runs without errors", result.returncode == 0)
    if result.returncode != 0:
        return
    out = json.loads(result.stdout.strip().splitlines()[-1])
    check("charts: the report is requested for the chosen period", out["path"] == "/api/soc/report?days=30")
    check("charts: the summary numbers are shown",
          (out["total"], out["open"], out["fp"], out["mttr"], out["resp"]) == ("4", "2", "50%", "2 h", "2"))
    check("charts: the period note names the period and the time zone", "last 30 days" in out["note"] and "UTC" in out["note"])
    check("charts: the trend is an svg", out["svgTag"] == "svg" and out["viewBox"] == "0 0 640 190")
    check("charts: the trend line has one point per day", out["points"] == SAMPLE_DAYS)
    check("charts: only days with alerts get a dot", out["dots"] == 3)
    check("charts: the axis shows three values and three dates", len(out["texts"]) == 6)
    check("charts: the first date label is month-day", sample["daily"][0]["date"][5:] in out["texts"])
    check("charts: severity chart has four rows", out["sevRows"] == 4)
    check("charts: the biggest bar is full width", out["sevLabel"] == "critical" and out["sevWidth"] == "100%")
    check("charts: critical uses the danger colour", out["sevClass"] == "rep-fill bad")
    check("charts: the other bar charts have the expected rows",
          (out["statusRows"], out["ruleRows"], out["targetRows"], out["outcomeRows"], out["actionRows"]) == (4, 3, 2, 4, 2))
    check("charts: an empty trend shows a message instead of an svg", out["emptyTrend"] == "p")
    check("charts: an empty bar chart shows its message", out["emptyBars"] == "Nothing here.")
    check("charts: the CSV button downloads the chosen period", out["csv"] == "/api/soc/report.csv?days=30")
    check("charts: a failed request shows the server message", out["toast"] == "Report failed.")


for section in (setup_db, section_access, section_period, section_numbers, section_csv, section_readonly,
                section_wiring, section_charts):
    guarded(section)

shutil.rmtree(TMP, ignore_errors=True)
print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
