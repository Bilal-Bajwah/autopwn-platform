"""Tamper-evident (hash-chained) audit trail for the AI-assisted SOC."""

import hashlib
import json
import threading

import ai_redactor

GENESIS = "0" * 64
MAX_DETAIL = 2000
_LOCK = threading.Lock()


def _detail_text(detail):
    if isinstance(detail, str):
        text = detail
    else:
        text = json.dumps(detail, sort_keys=True, ensure_ascii=True, default=str)
    text, _ = ai_redactor.redact_text(text)
    return text[:MAX_DETAIL]


def _digest(prev_hash, ts, event, actor, detail):
    payload = "\x1f".join((prev_hash, ts, event, actor, detail))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record(conn, event, actor="system", detail=""):
    """Append one entry; secrets in detail are redacted before hashing."""
    event = str(event)[:100]
    actor = str(actor or "system")[:100]
    detail_text = _detail_text(detail)
    with _LOCK:
        row = conn.execute(
            "SELECT entry_hash FROM ai_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = row[0] if row else GENESIS
        ts = conn.execute("SELECT strftime('%Y-%m-%d %H:%M:%S', 'now')").fetchone()[0]
        entry_hash = _digest(prev_hash, ts, event, actor, detail_text)
        cur = conn.execute(
            "INSERT INTO ai_audit (ts, event, actor, detail, prev_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (ts, event, actor, detail_text, prev_hash, entry_hash),
        )
        conn.commit()
    return cur.lastrowid


def verify_chain(conn):
    """Return (True, None) if intact, else (False, id_of_first_bad_entry)."""
    expected_prev = GENESIS
    rows = conn.execute(
        "SELECT id, ts, event, actor, detail, prev_hash, entry_hash "
        "FROM ai_audit ORDER BY id"
    ).fetchall()
    for row in rows:
        row_id, ts, event, actor, detail, prev_hash, entry_hash = tuple(row)
        if prev_hash != expected_prev:
            return False, row_id
        if _digest(prev_hash, ts, event, actor, detail or "") != entry_hash:
            return False, row_id
        expected_prev = entry_hash
    return True, None


def recent(conn, limit=50):
    """Newest entries first, as plain dicts."""
    rows = conn.execute(
        "SELECT id, ts, event, actor, detail FROM ai_audit ORDER BY id DESC LIMIT ?",
        (int(limit),),
    ).fetchall()
    return [dict(zip(("id", "ts", "event", "actor", "detail"), tuple(r))) for r in rows]
