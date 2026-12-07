"""Regression suite: cached attack-path and risk results never go stale.

Runs on a temporary copy of the database and a temporary cache file, so the live
database and the live caches are never modified.
"""
import os
import shutil
import sqlite3
import sys
import tempfile
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import attack_path_engine as ape
import config
import risk_engine
from cache_fingerprint import scan_fingerprint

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
    return conn.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", list(row.values())).lastrowid


def main():
    """Change a scan's data step by step and verify cached results follow it."""
    global failed
    live_db = config.DATABASE_PATH
    saved = (ape.DB_PATH, ape.CACHE_DB, ape.CFG["enable_cache"], config.DATABASE_PATH)
    tmpdir = tempfile.mkdtemp(prefix="m7m_")
    conn = None
    try:
        tmp_db = os.path.join(tmpdir, "synthetic.db")
        shutil.copy2(live_db, tmp_db)
        ape.DB_PATH = tmp_db
        ape.CACHE_DB = os.path.join(tmpdir, "ap_cache.db")
        ape.CFG["enable_cache"] = True
        ape._init_cache_db()
        config.DATABASE_PATH = tmp_db

        conn = sqlite3.connect(tmp_db)
        scan_id = fill(conn, "scans", {"target_ip": "10.255.255.2", "status": "completed"})
        svc_id = fill(conn, "services", {"scan_id": scan_id, "port": 445, "protocol": "tcp",
                                         "state": "open", "service_name": "microsoft-ds"})
        conn.commit()
        fp_empty = scan_fingerprint(scan_id, tmp_db)
        check("fingerprint is stable while data is unchanged", fp_empty == scan_fingerprint(scan_id, tmp_db))

        vid = fill(conn, "vulnerabilities", {"scan_id": scan_id, "service_id": svc_id,
                                             "cve_id": "CVE-2099-0002", "severity": "High",
                                             "description": "synthetic finding"})
        fill(conn, "remediation_log", {"scan_id": scan_id, "vulnerability_id": vid,
                                       "cve_id": "CVE-2099-0002", "category": "synthetic",
                                       "status": "pending_approval"})
        conn.commit()
        check("fingerprint changes when a finding is added", scan_fingerprint(scan_id, tmp_db) != fp_empty)

        fp_pending = scan_fingerprint(scan_id, tmp_db)
        ape_key_pending = ape._cache_key(scan_id)
        risk_key_pending = risk_engine._cache_key(scan_id)
        before = ape.build_attack_graph(scan_id)["summary"]["exposed"]
        check("cached graph shows exposure while the fix is pending", before is True)

        conn.execute("UPDATE remediation_log SET status='applied' WHERE scan_id=?", (scan_id,))
        conn.commit()
        check("fingerprint changes when a fix status changes", scan_fingerprint(scan_id, tmp_db) != fp_pending)
        after = ape.build_attack_graph(scan_id)["summary"]["exposed"]
        check("graph is rebuilt after the fix (cache enabled)", after is False)
        check("attack-path cache key changes with the data", ape._cache_key(scan_id) != ape_key_pending)
        check("risk cache key changes with the data", risk_engine._cache_key(scan_id) != risk_key_pending)

        missing = os.path.join(tmpdir, "does_not_exist.db")
        check("unreadable database never gives a reusable key",
              scan_fingerprint(scan_id, missing) != scan_fingerprint(scan_id, missing))
    except Exception:
        failed += 1
        traceback.print_exc()
    finally:
        ape.DB_PATH, ape.CACHE_DB, ape.CFG["enable_cache"], config.DATABASE_PATH = saved
        if conn is not None:
            conn.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
    print(f"RESULT: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
