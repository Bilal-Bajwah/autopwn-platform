import sqlite3
import os
from datetime import datetime
from config import DATABASE_PATH

def get_connection():
    """Returns a new SQLite connection with row factory enabled."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Creates all required tables if they don't already exist."""
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    conn = get_connection()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            status TEXT DEFAULT 'pending'
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            port INTEGER,
            protocol TEXT,
            state TEXT,
            service_name TEXT,
            product TEXT,
            version TEXT,
            extra_info TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS web_fingerprints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            port INTEGER,
            plugin_name TEXT,
            plugin_result TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            service_id INTEGER,
            cve_id TEXT,
            description TEXT,
            severity TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id),
            FOREIGN KEY(service_id) REFERENCES services(id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS exploit_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            vulnerability_id INTEGER,
            module_used TEXT,
            success INTEGER DEFAULT 0,
            proof_output TEXT,
            attempted_at TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id),
            FOREIGN KEY(vulnerability_id) REFERENCES vulnerabilities(id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS whitelisted_targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_or_cidr TEXT NOT NULL UNIQUE,
            added_at TEXT,
            note TEXT
        )
    """)

    conn.commit()
    conn.close()
    print(f"[+] Database initialized at: {DATABASE_PATH}")


def create_scan(target_ip):
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        "INSERT INTO scans (target_ip, started_at, status) VALUES (?, ?, ?)",
        (target_ip, datetime.utcnow().isoformat(), "running")
    )
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def finish_scan(scan_id, status="completed"):
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        "UPDATE scans SET finished_at = ?, status = ? WHERE id = ?",
        (datetime.utcnow().isoformat(), status, scan_id)
    )
    conn.commit()
    conn.close()


def get_all_scans():
    conn = get_connection()
    c = conn.cursor()
    rows = c.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(row) for row in rows]


# ---------- Chapter 3: Reconnaissance data storage ----------

def save_service(scan_id, port, protocol, state, service_name, product, version, extra_info):
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        INSERT INTO services (scan_id, port, protocol, state, service_name, product, version, extra_info)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (scan_id, port, protocol, state, service_name, product, version, extra_info))
    conn.commit()
    service_id = c.lastrowid
    conn.close()
    return service_id


def save_web_fingerprint(scan_id, port, plugin_name, plugin_result):
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        INSERT INTO web_fingerprints (scan_id, port, plugin_name, plugin_result)
        VALUES (?, ?, ?, ?)
    """, (scan_id, port, plugin_name, plugin_result))
    conn.commit()
    conn.close()


def get_scan_details(scan_id):
    """Returns full scan info: metadata + all services + all web fingerprints."""
    conn = get_connection()
    c = conn.cursor()

    scan = c.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        conn.close()
        return None

    services = c.execute("SELECT * FROM services WHERE scan_id = ?", (scan_id,)).fetchall()
    web_fingerprints = c.execute("SELECT * FROM web_fingerprints WHERE scan_id = ?", (scan_id,)).fetchall()
    vulnerabilities = c.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,)).fetchall()

    conn.close()
    return {
        "scan": dict(scan),
        "services": [dict(row) for row in services],
        "web_fingerprints": [dict(row) for row in web_fingerprints],
        "vulnerabilities": [dict(row) for row in vulnerabilities]
    }


# ---------- Chapter 4: Vulnerability matching storage ----------

def save_vulnerability(scan_id, service_id, cve_id, description, severity):
    conn = get_connection()
    c = conn.cursor()
    c.execute("""
        INSERT INTO vulnerabilities (scan_id, service_id, cve_id, description, severity)
        VALUES (?, ?, ?, ?, ?)
    """, (scan_id, service_id, cve_id, description, severity))
    conn.commit()
    vuln_id = c.lastrowid
    conn.close()
    return vuln_id


def get_vulnerabilities_for_scan(scan_id):
    conn = get_connection()
    c = conn.cursor()
    rows = c.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,)).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def save_exploit_result(scan_id, vulnerability_id, module_used, success, proof_output):
    conn = sqlite3.connect(DATABASE_PATH)
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO exploit_attempts
        (scan_id, vulnerability_id, module_used, success, proof_output, attempted_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        scan_id,
        vulnerability_id,
        module_used,
        1 if success else 0,
        proof_output,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))
    conn.commit()
    conn.close()


def get_vulnerabilities_for_scan(scan_id):
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT id, cve_id, service_id FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
    rows = cur.fetchall()
    conn.close()
    return [dict(row) for row in rows]
