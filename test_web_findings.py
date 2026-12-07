"""Tests for web_findings.py using a temporary web_fingerprints table."""
import os
import sqlite3
import tempfile

import web_findings as wf

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")


def make_db(rows):
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE web_fingerprints (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                 "scan_id INTEGER NOT NULL, port INTEGER, plugin_name TEXT, plugin_result TEXT)")
    conn.executemany("INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result) "
                     "VALUES (?,?,?,?)", rows)
    conn.commit()
    conn.close()
    return path


def main():
    rows = [
        (1, 80, "Clickjacking", "param=static-suffix payload=/profile severity=medium"),
        (1, 80, "Clickjacking", "param=static-suffix payload=/profile severity=medium"),
        (1, 80, "SQL Injection (error-based)", "param=id payload=' OR 1=1 -- severity=critical"),
        (1, 80, "Weird Payload", "param=q payload=x severity=low y severity=High"),
        (1, 80, "Null Params", "param=None payload=None severity=HIGH"),
        (1, 80, "Odd Severity", "param=a payload=b severity=weird"),
        (1, 443, "SSLyze:weak cipher", "TLS 1.0 enabled (severity=medium)"),
        (1, 80, "Apache", "2.2.8"),
        (1, 80, "Nikto", "OSVDB-877: HTTP TRACE method is active"),
        (1, 80, "enum4linux:general", '{"cve": "CVE-2008-4250"}'),
        (1, 80, "", "param=a payload=b severity=low"),
        (1, 80, "No Result", None),
        (2, 80, "Open Redirect", "param=next payload=https://evil.example severity=medium"),
    ]
    path = make_db(rows)
    try:
        r = wf.load_findings(1, path)
        types = [f["type"] for f in r]
        check("webvuln rows parsed, other plugins ignored",
              "Apache" not in types and "Nikto" not in types
              and "SSLyze:weak cipher" not in types and "enum4linux:general" not in types)
        check("duplicates removed", types.count("Clickjacking") == 1)
        check("empty plugin name or None result ignored", "" not in types and "No Result" not in types)
        check("finding count", len(r) == 5)

        sql = next(f for f in r if f["type"].startswith("SQL"))
        check("parameter parsed", sql["parameter"] == "id")
        check("payload keeps embedded text and spaces", sql["payload"] == "' OR 1=1 --")
        check("severity lower-cased", sql["severity"] == "critical")
        check("port carried", sql["port"] == 80)

        wp = next(f for f in r if f["type"] == "Weird Payload")
        check("payload containing 'severity=' handled (last one wins)",
              wp["payload"] == "x severity=low y" and wp["severity"] == "high")
        npar = next(f for f in r if f["type"] == "Null Params")
        check("'None' becomes empty string", npar["parameter"] == "" and npar["payload"] == "")
        check("severity upper-case normalised", npar["severity"] == "high")
        check("unknown severity becomes info", next(f for f in r if f["type"] == "Odd Severity")["severity"] == "info")

        r2 = wf.load_findings(2, path)
        check("scan isolation", [f["type"] for f in r2] == ["Open Redirect"])
        check("unknown scan returns empty list", wf.load_findings(999, path) == [])
        check("missing database returns empty list", wf.load_findings(1, "/tmp/no_such_db_zz.db") == [])

        bare = tempfile.mktemp(suffix=".db")
        sqlite3.connect(bare).close()
        check("database without table returns empty list", wf.load_findings(1, bare) == [])
        os.remove(bare)

        os.environ["AUTOPWN_DB_PATH"] = path
        check("env var overrides db path", wf.main_db_path() == path and len(wf.load_findings(1)) == 5)
        del os.environ["AUTOPWN_DB_PATH"]

        check("parse_fingerprint rejects non-webvuln result", wf.parse_fingerprint("Apache", "2.2.8") is None)
        s = wf.severity_summary(r)
        check("severity summary", s["critical"] == 1 and s["high"] == 2 and s["medium"] == 1
              and s["info"] == 1 and s["low"] == 0)
        check("summary has every level", set(s) == set(wf.SEVERITY_ORDER))
        check("summary handles None", wf.severity_summary(None) == {k: 0 for k in wf.SEVERITY_ORDER})
    finally:
        os.remove(path)

    print(f"RESULT: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
