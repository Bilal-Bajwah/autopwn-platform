"""Shared SQLite schema for Module 11 (AI-assisted exploitation confirmation)."""

import sqlite3

import ai_db

SCHEMA = """
CREATE TABLE IF NOT EXISTS redteam_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    created_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending, approved, rejected, completed
    reason TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    decided_by TEXT,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS redteam_plan_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id INTEGER NOT NULL REFERENCES redteam_plans(id),
    seq INTEGER NOT NULL,
    technique_id TEXT NOT NULL,
    target_detail TEXT,
    target_url TEXT,
    rationale TEXT
);

CREATE TABLE IF NOT EXISTS redteam_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_item_id INTEGER NOT NULL REFERENCES redteam_plan_items(id),
    status TEXT NOT NULL,  -- confirmed, not_confirmed, inconclusive, error
    evidence TEXT,
    ran_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def connect():
    conn = ai_db.connect()
    conn.executescript(SCHEMA)
    # Migration for DBs created before Part 11.3a (CREATE TABLE IF NOT
    # EXISTS above does not alter an already-existing table).
    try:
        conn.execute("ALTER TABLE redteam_plan_items ADD COLUMN target_url TEXT")
    except sqlite3.OperationalError:
        pass  # column already exists
    conn.commit()
    return conn
