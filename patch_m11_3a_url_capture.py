"""Part 11.3a - thread the real URL from scanner findings through to
redteam_plan_items.target_url, so Part 11.3 probers have a real endpoint
to send requests to instead of just a port number.

Backward compatible: old web_fingerprints rows without a url= field parse
with url="" (same as before this patch).
"""
import os
import shutil
import sqlite3
import sys

STAMP = "m11_3a_url_capture"


def backup(path):
    bak = f"{path}.bak_{STAMP}"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        print(f"  backed up -> {bak}")
    else:
        print(f"  backup already exists, skipping: {bak}")


def patch_file(path, replacements):
    backup(path)
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    for old, new in replacements:
        if old not in content:
            print(f"!! PATTERN NOT FOUND in {path}, aborting this file:")
            print(repr(old[:200]))
            sys.exit(1)
        if content.count(old) != 1:
            print(f"!! PATTERN NOT UNIQUE in {path} ({content.count(old)} matches), aborting:")
            print(repr(old[:200]))
            sys.exit(1)
        content = content.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    print(f"  patched: {path}")


# ---------------------------------------------------------------- 1) recon_pipeline.py

print("=== 1) scanner/recon_pipeline.py ===")
patch_file(
    "scanner/recon_pipeline.py",
    [
        (
            '                    for f in wv:\n'
            '                        save_web_fingerprint(\n'
            '                            scan_id, port, f["type"],\n'
            '                            f"param={f.get(\'parameter\')} payload={f.get(\'payload\')} "\n'
            '                            f"severity={f.get(\'severity\')}"\n'
            '                        )\n'
            '                        summary["webvuln_findings"].append({**f, "port": port})',

            '                    for f in wv:\n'
            '                        save_web_fingerprint(\n'
            '                            scan_id, port, f["type"],\n'
            '                            f"param={f.get(\'parameter\')} payload={f.get(\'payload\')} "\n'
            '                            f"severity={f.get(\'severity\')} url={f.get(\'url\') or \'-\'}"\n'
            '                        )\n'
            '                        summary["webvuln_findings"].append({**f, "port": port})'
        )
    ],
)

# ---------------------------------------------------------------- 2) web_findings.py

print("=== 2) web_findings.py ===")
patch_file(
    "web_findings.py",
    [
        (
            'recon_pipeline.py saves every web vulnerability finding into the\n'
            'web_fingerprints table of the main database as:\n'
            '    plugin_name   = finding type\n'
            '    plugin_result = "param=<parameter> payload=<payload> severity=<severity>"\n'
            'This module parses those rows back into finding dictionaries so the report',

            'recon_pipeline.py saves every web vulnerability finding into the\n'
            'web_fingerprints table of the main database as:\n'
            '    plugin_name   = finding type\n'
            '    plugin_result = "param=<parameter> payload=<payload> severity=<severity> url=<url>"\n'
            '(the trailing url= field was added in Part 11.3a; rows written before that\n'
            'patch have no url= segment and parse with url="").\n'
            'This module parses those rows back into finding dictionaries so the report'
        ),
        (
            '_RESULT_RE = re.compile(\n'
            '    r"^param=(?P<param>.*?) payload=(?P<payload>.*) severity=(?P<sev>[A-Za-z]+)\\s*$", re.S)',

            '_RESULT_RE = re.compile(\n'
            '    r"^param=(?P<param>.*?) payload=(?P<payload>.*) severity=(?P<sev>[A-Za-z]+)"\n'
            '    r"(?: url=(?P<url>.*))?\\s*$", re.S)'
        ),
        (
            '    sev = match.group("sev").lower()\n'
            '    return {\n'
            '        "type": plugin_name.strip(),\n'
            '        "parameter": _none_to_empty(match.group("param")),\n'
            '        "payload": _none_to_empty(match.group("payload")),\n'
            '        "severity": sev if sev in SEVERITY_ORDER else "info",\n'
            '        "port": port,\n'
            '        "source": "web_fingerprints",\n'
            '    }',

            '    sev = match.group("sev").lower()\n'
            '    return {\n'
            '        "type": plugin_name.strip(),\n'
            '        "parameter": _none_to_empty(match.group("param")),\n'
            '        "payload": _none_to_empty(match.group("payload")),\n'
            '        "severity": sev if sev in SEVERITY_ORDER else "info",\n'
            '        "port": port,\n'
            '        "url": _none_to_empty(match.group("url")),\n'
            '        "source": "web_fingerprints",\n'
            '    }'
        ),
    ],
)

# ---------------------------------------------------------------- 3) redteam_db.py

print("=== 3) redteam_db.py ===")
patch_file(
    "redteam_db.py",
    [
        (
            'CREATE TABLE IF NOT EXISTS redteam_plan_items (\n'
            '    id INTEGER PRIMARY KEY AUTOINCREMENT,\n'
            '    plan_id INTEGER NOT NULL REFERENCES redteam_plans(id),\n'
            '    seq INTEGER NOT NULL,\n'
            '    technique_id TEXT NOT NULL,\n'
            '    target_detail TEXT,\n'
            '    rationale TEXT\n'
            ');',

            'CREATE TABLE IF NOT EXISTS redteam_plan_items (\n'
            '    id INTEGER PRIMARY KEY AUTOINCREMENT,\n'
            '    plan_id INTEGER NOT NULL REFERENCES redteam_plans(id),\n'
            '    seq INTEGER NOT NULL,\n'
            '    technique_id TEXT NOT NULL,\n'
            '    target_detail TEXT,\n'
            '    target_url TEXT,\n'
            '    rationale TEXT\n'
            ');'
        ),
        (
            'def connect():\n'
            '    conn = ai_db.connect()\n'
            '    conn.executescript(SCHEMA)\n'
            '    conn.commit()\n'
            '    return conn',

            'def connect():\n'
            '    conn = ai_db.connect()\n'
            '    conn.executescript(SCHEMA)\n'
            '    # Migration for DBs created before Part 11.3a (CREATE TABLE IF NOT\n'
            '    # EXISTS above does not alter an already-existing table).\n'
            '    try:\n'
            '        conn.execute("ALTER TABLE redteam_plan_items ADD COLUMN target_url TEXT")\n'
            '    except sqlite3.OperationalError:\n'
            '        pass  # column already exists\n'
            '    conn.commit()\n'
            '    return conn'
        ),
    ],
)
# redteam_db.py uses sqlite3 only via ai_db; make sure sqlite3 is importable here too
with open("redteam_db.py", "r", encoding="utf-8") as fh:
    _c = fh.read()
if "import sqlite3" not in _c:
    _c = _c.replace("import ai_db", "import sqlite3\n\nimport ai_db", 1)
    with open("redteam_db.py", "w", encoding="utf-8") as fh:
        fh.write(_c)
    print("  added 'import sqlite3' to redteam_db.py")

# ---------------------------------------------------------------- 4) redteam_plan.py

print("=== 4) redteam_plan.py ===")
patch_file(
    "redteam_plan.py",
    [
        (
            '            conn.execute(\n'
            '                "INSERT INTO redteam_plan_items "\n'
            '                "(plan_id, seq, technique_id, target_detail, rationale) "\n'
            '                "VALUES (?, ?, ?, ?, ?)",\n'
            '                (\n'
            '                    plan_id,\n'
            '                    seq,\n'
            '                    technique_id,\n'
            '                    _target_detail(finding),\n'
            '                    _build_rationale(technique_id, finding),\n'
            '                ),\n'
            '            )',

            '            conn.execute(\n'
            '                "INSERT INTO redteam_plan_items "\n'
            '                "(plan_id, seq, technique_id, target_detail, target_url, rationale) "\n'
            '                "VALUES (?, ?, ?, ?, ?, ?)",\n'
            '                (\n'
            '                    plan_id,\n'
            '                    seq,\n'
            '                    technique_id,\n'
            '                    _target_detail(finding),\n'
            '                    finding.get("url") or "",\n'
            '                    _build_rationale(technique_id, finding),\n'
            '                ),\n'
            '            )'
        ),
        (
            '        prober = PROBERS.get(item["technique_id"])\n'
            '        if prober:\n'
            '            status, evidence = prober(target, item["target_detail"])',

            '        prober = PROBERS.get(item["technique_id"])\n'
            '        if prober:\n'
            '            status, evidence = prober(target, item["target_detail"], item["target_url"])'
        ),
        (
            'PROBERS = {}  # technique_id -> callable(target, target_detail) -> (status, evidence)',

            'PROBERS = {}  # technique_id -> callable(target, target_detail, target_url) -> (status, evidence)'
        ),
    ],
)

print("\nALL FILES PATCHED OK.")
