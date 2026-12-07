"""Shared SQLite helpers and schema for the AI-assisted SOC (Module 10)."""

import os
import sqlite3

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "database", "autopwn.db"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS ai_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    provider TEXT NOT NULL,
    model TEXT,
    alert_id INTEGER,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    latency_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_ts ON ai_usage(ts);
CREATE TABLE IF NOT EXISTS ai_verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    fingerprint TEXT,
    provider TEXT NOT NULL,
    model TEXT,
    verdict TEXT NOT NULL
        CHECK(verdict IN ('true_positive', 'false_positive', 'needs_review')),
    confidence INTEGER NOT NULL DEFAULT 0,
    severity TEXT,
    summary TEXT,
    explanation TEXT,
    attack_vector TEXT,
    mitre TEXT,
    indicators TEXT,
    actions TEXT,
    email_summary TEXT,
    injection_suspected INTEGER NOT NULL DEFAULT 0,
    injection_hits TEXT,
    status TEXT NOT NULL DEFAULT 'new',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ai_verdicts_alert ON ai_verdicts(alert_id);
CREATE INDEX IF NOT EXISTS idx_ai_verdicts_fp ON ai_verdicts(fingerprint);
CREATE TABLE IF NOT EXISTS ai_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TIMESTAMP NOT NULL,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail TEXT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def ensure_schema(conn):
    """Create the AI tables if they do not exist (idempotent)."""
    conn.executescript(SCHEMA)
    conn.commit()


def connect(path=None):
    """Open the platform database and make sure the AI tables exist."""
    path = path or os.environ.get("AUTOPWN_DB_PATH") or DEFAULT_DB_PATH
    conn = sqlite3.connect(os.path.expanduser(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    ensure_schema(conn)
    return conn
