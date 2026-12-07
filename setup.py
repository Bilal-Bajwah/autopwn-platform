#!/usr/bin/env python3
"""
setup.py - first-run setup for the AutoPwn platform.

Creates the SQLite database from schema.sql, seeds the platform settings row and
creates the first administrator account. Safe to run again: an existing
administrator is never changed (use reset_admin_password.py for recovery).

Usage:
    python3 setup.py                      interactive prompts
    python3 setup.py --db /path/to.db     use another database file
    python3 setup.py --non-interactive    read AUTOPWN_ADMIN_NAME, AUTOPWN_ADMIN_EMAIL
                                          and AUTOPWN_ADMIN_PASSWORD from the environment
"""
import argparse
import getpass
import os
import re
import sqlite3
import sys

from werkzeug.security import generate_password_hash

ROOT = os.path.dirname(os.path.abspath(__file__))
SCHEMA_FILE = os.path.join(ROOT, "schema.sql")
DEFAULT_DB = os.path.join(ROOT, "database", "autopwn.db")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def password_problem(password):
    if len(password) < 12 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must be at least 12 characters and contain letters and digits."
    return None


def read_credentials(non_interactive):
    if non_interactive:
        name = os.environ.get("AUTOPWN_ADMIN_NAME", "").strip()
        email = os.environ.get("AUTOPWN_ADMIN_EMAIL", "").strip().lower()
        password = os.environ.get("AUTOPWN_ADMIN_PASSWORD", "")
        if not (name and email and password):
            return None, ("AUTOPWN_ADMIN_NAME, AUTOPWN_ADMIN_EMAIL and AUTOPWN_ADMIN_PASSWORD "
                          "are required in non-interactive mode.")
    else:
        name = input("Administrator full name: ").strip()
        email = input("Administrator e-mail: ").strip().lower()
        password = getpass.getpass("Password (min 12 chars, letters and digits): ")
        if password != getpass.getpass("Repeat password: "):
            return None, "Passwords do not match."
    if not name:
        return None, "Full name is required."
    if not EMAIL_RE.match(email):
        return None, "A valid e-mail address is required."
    problem = password_problem(password)
    if problem:
        return None, problem
    return (name, email, password), None


def admin_exists(db_path):
    if not os.path.exists(db_path):
        return False
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT 1 FROM users WHERE is_admin = 1 LIMIT 1").fetchone() is not None
    except sqlite3.OperationalError:
        return False
    finally:
        conn.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="AutoPwn first-run setup")
    parser.add_argument("--db", default=DEFAULT_DB, help="database file (default: database/autopwn.db)")
    parser.add_argument("--non-interactive", action="store_true", help="read the administrator details from the environment")
    args = parser.parse_args(argv)
    db_path = os.path.abspath(args.db)

    if not os.path.exists(SCHEMA_FILE):
        print("[-] schema.sql was not found next to setup.py.")
        return 1
    if admin_exists(db_path):
        print("[+] An administrator account already exists. Nothing was changed.")
        print("    Use reset_admin_password.py if the password was lost.")
        return 0

    credentials, error = read_credentials(args.non_interactive)
    if error:
        print("[-] " + error)
        return 1
    name, email, password = credentials

    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        with open(SCHEMA_FILE, "r", encoding="utf-8") as handle:
            conn.executescript(handle.read())
        conn.execute("INSERT OR IGNORE INTO platform_settings (id, kill_switch_active) VALUES (1, 0)")
        conn.execute(
            "INSERT INTO users (full_name, email, password_hash, purpose, email_verified, account_status, "
            "trust_score, is_admin, must_change_password, role) "
            "VALUES (?, ?, ?, 'company', 1, 'active', 50, 1, 0, 'admin')",
            (name, email, generate_password_hash(password)),
        )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        print("[-] Setup failed: %s" % exc)
        return 1
    finally:
        conn.close()

    os.chmod(db_path, 0o600)
    print("[+] Database ready at %s" % db_path)
    print("[+] Administrator created: %s" % email)
    print("[+] Next: python3 app.py, then open http://127.0.0.1:5000/dashboard")
    return 0


if __name__ == "__main__":
    sys.exit(main())
