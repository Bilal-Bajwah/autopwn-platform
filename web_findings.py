"""Bridge between stored web scan results and the reporting layers.

recon_pipeline.py saves every web vulnerability finding into the
web_fingerprints table of the main database as:
    plugin_name   = finding type
    plugin_result = "param=<parameter> payload=<payload> severity=<severity> url=<url>"
(the trailing url= field was added in Part 11.3a; rows written before that
patch have no url= segment and parse with url="").
This module parses those rows back into finding dictionaries so the report
generator and dashboard API can use them. Other plugins (WhatWeb, Nikto,
SSLyze, enum4linux) use different result formats and are ignored here.
"""
import os
import re
import sqlite3

_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(_HERE, "database", "autopwn.db")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_RESULT_RE = re.compile(
    r"^param=(?P<param>.*?) payload=(?P<payload>.*) severity=(?P<sev>[A-Za-z]+)"
    r"(?: url=(?P<url>.*))?\s*$", re.S)


def main_db_path():
    """Resolve the main database path (env override, database module, default)."""
    env = os.environ.get("AUTOPWN_DB_PATH")
    if env:
        return env
    try:
        import database
        for attr in ("DB_PATH", "DB_FILE", "DATABASE_PATH", "DATABASE"):
            value = getattr(database, attr, None)
            if isinstance(value, str) and value:
                return value
    except Exception:
        pass
    return DEFAULT_DB


def _none_to_empty(value):
    value = (value or "").strip()
    return "" if value in ("None", "-") else value


def parse_fingerprint(plugin_name, plugin_result, port=None):
    """Return a finding dict for a webvuln row, or None for any other plugin row."""
    match = _RESULT_RE.match(plugin_result or "")
    if not match or not (plugin_name or "").strip():
        return None
    sev = match.group("sev").lower()
    return {
        "type": plugin_name.strip(),
        "parameter": _none_to_empty(match.group("param")),
        "payload": _none_to_empty(match.group("payload")),
        "severity": sev if sev in SEVERITY_ORDER else "info",
        "port": port,
        "url": _none_to_empty(match.group("url")),
        "source": "web_fingerprints",
    }


def load_findings(scan_id, db_path=None):
    """Return de-duplicated web findings of a scan (empty list on any problem)."""
    path = db_path or main_db_path()
    if not os.path.exists(path):
        return []
    try:
        conn = sqlite3.connect(path)
        try:
            rows = conn.execute(
                "SELECT plugin_name, plugin_result, port FROM web_fingerprints "
                "WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    seen, result = set(), []
    for name, res, port in rows:
        f = parse_fingerprint(name, res, port)
        if not f:
            continue
        key = (f["type"], f["parameter"], f["payload"], f["port"])
        if key in seen:
            continue
        seen.add(key)
        result.append(f)
    return result


def severity_summary(findings):
    """Counts per severity, always containing every level."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings or []:
        sev = str(f.get("severity") or "info").lower()
        counts[sev if sev in counts else "info"] += 1
    return counts
