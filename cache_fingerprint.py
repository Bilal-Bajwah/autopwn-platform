"""Cache fingerprint helper.

The attack-path and risk caches are keyed by scan id. This module adds a short
fingerprint of the scan's services, findings and fix statuses to that key, so a
cached result is reused only while the underlying data is unchanged.
"""
import hashlib
import os
import sqlite3
import time
import urllib.parse

_QUERIES = (
    ("services", "SELECT id, state FROM services WHERE scan_id = ? ORDER BY id"),
    ("vulnerabilities", "SELECT id, severity FROM vulnerabilities WHERE scan_id = ? ORDER BY id"),
    ("remediation", "SELECT id, status FROM remediation_log WHERE scan_id = ? ORDER BY id"),
)


_OPTIONAL_QUERIES = (
    ("web_findings", "SELECT id, plugin_name, plugin_result FROM web_fingerprints WHERE scan_id = ? ORDER BY id"),
)


def scan_fingerprint(scan_id, db_path=None):
    """Return a short hash of the scan's current data.

    If the database cannot be read, a unique value is returned so that a cached
    result is never reused when freshness cannot be verified.
    """
    if db_path is None:
        import config
        db_path = config.DATABASE_PATH
    try:
        uri = "file:" + urllib.parse.quote(os.path.abspath(db_path)) + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            digest = hashlib.sha256()
            for name, sql in _QUERIES:
                digest.update(name.encode())
                for row in conn.execute(sql, (scan_id,)).fetchall():
                    digest.update(repr(tuple(row)).encode())
            for name, sql in _OPTIONAL_QUERIES:
                digest.update(name.encode())
                try:
                    for row in conn.execute(sql, (scan_id,)).fetchall():
                        digest.update(repr(tuple(row)).encode())
                except sqlite3.OperationalError:
                    pass
        finally:
            conn.close()
        return digest.hexdigest()[:16]
    except Exception:
        return f"unreadable-{time.time_ns()}"
