"""Regression suite: attack graph exposure status, chokepoints and HTML export.

Works on a temporary copy of the database, so the live database is never modified.
"""
import os
import shutil
import sqlite3
import sys
import tempfile
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import attack_path_engine as ape
from config import DATABASE_PATH

passed = 0
failed = 0


def check(name, condition):
    """Record one check result."""
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")


def fill(conn, table, values):
    """Insert a row, giving safe defaults to any required column not supplied."""
    row = {}
    for _cid, name, ctype, notnull, dflt, pk in conn.execute(f"PRAGMA table_info({table})").fetchall():
        if name in values:
            row[name] = values[name]
        elif notnull and dflt is None and not pk:
            kind = (ctype or "").upper()
            if "INT" in kind:
                row[name] = 0
            elif "REAL" in kind or "FLOA" in kind or "DOUB" in kind:
                row[name] = 0.0
            else:
                row[name] = ""
    names = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    cur = conn.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", list(row.values()))
    return cur.lastrowid


def snapshot(scan_id, tmpdir, name):
    """Build the graph and export the HTML; return (summary, html text)."""
    summary = ape.build_attack_graph(scan_id)["summary"]
    path = os.path.join(tmpdir, name + ".html")
    ape.export_attack_graph_html(scan_id, path)
    with open(path, encoding="utf-8") as handle:
        return summary, handle.read()


def main():
    """Run the four exposure scenarios on a temporary database copy."""
    global failed
    tmpdir = tempfile.mkdtemp(prefix="m7l_")
    original_path = ape.DB_PATH
    original_cache = ape.CFG["enable_cache"]
    conn = None
    try:
        tmp_db = os.path.join(tmpdir, "synthetic.db")
        shutil.copy2(DATABASE_PATH, tmp_db)
        ape.DB_PATH = tmp_db
        ape.CFG["enable_cache"] = False  # cache is keyed by scan_id and would return stale graphs
        conn = sqlite3.connect(tmp_db)
        scan_id = fill(conn, "scans", {"target_ip": "10.255.255.1", "status": "completed"})
        svc_id = fill(conn, "services", {"scan_id": scan_id, "port": 445, "protocol": "tcp",
                                         "state": "open", "service_name": "microsoft-ds"})
        conn.commit()

        print("A) no vulnerabilities")
        summary, page = snapshot(scan_id, tmpdir, "a")
        check("A: not exposed", summary["exposed"] is False)
        check("A: no chokepoints", summary["chokepoints"] == [])
        check("A: html says no unremediated exposure", "No unremediated exposure" in page)

        print("B) one unpatched vulnerability")
        vid = fill(conn, "vulnerabilities", {"scan_id": scan_id, "service_id": svc_id,
                                             "cve_id": "CVE-2099-0001", "severity": "High",
                                             "description": "synthetic finding"})
        conn.commit()
        summary, page = snapshot(scan_id, tmpdir, "b")
        check("B: exposed", summary["exposed"] is True)
        check("B: chokepoints reported", len(summary["chokepoints"]) > 0)
        check("B: html says unremediated exposure present", "Unremediated exposure present" in page)
        check("B: html has no COMPROMISED wording", "COMPROMISED" not in page)

        print("C) vulnerability with a pending fix")
        fill(conn, "remediation_log", {"scan_id": scan_id, "vulnerability_id": vid,
                                       "cve_id": "CVE-2099-0001", "category": "synthetic",
                                       "status": "pending_approval"})
        conn.commit()
        summary, page = snapshot(scan_id, tmpdir, "c")
        check("C: still exposed", summary["exposed"] is True)
        check("C: html says unremediated exposure present", "Unremediated exposure present" in page)

        print("D) vulnerability with an applied fix")
        conn.execute("UPDATE remediation_log SET status='applied' WHERE scan_id=?", (scan_id,))
        conn.commit()
        summary, page = snapshot(scan_id, tmpdir, "d")
        check("D: not exposed", summary["exposed"] is False)
        check("D: no chokepoints", summary["chokepoints"] == [])
        check("D: one remediation applied", summary["remediation_applied"] == 1)
        check("D: html says no unremediated exposure", "No unremediated exposure" in page)

        print("E) html encoding")
        check("E: html declares utf-8", '<meta charset="utf-8">' in page)
    except Exception:
        failed += 1
        traceback.print_exc()
    finally:
        ape.DB_PATH = original_path
        ape.CFG["enable_cache"] = original_cache
        if conn is not None:
            conn.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
