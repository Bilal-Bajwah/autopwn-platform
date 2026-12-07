"""Operator tool: resets the first administrator's password after taking a database backup."""

import getpass
import os
import re
import shutil
import sqlite3
import sys
from datetime import datetime

from werkzeug.security import generate_password_hash

from config import DATABASE_PATH


def main():
    if not os.path.exists(DATABASE_PATH):
        print(f"[-] Database not found at {DATABASE_PATH}")
        sys.exit(1)

    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    admin = conn.execute(
        "SELECT id, email FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1"
    ).fetchone()
    if admin is None:
        conn.close()
        print("[-] No admin user found.")
        sys.exit(1)

    print(f"[+] Resetting password for admin: {admin['email']} (id {admin['id']})")
    first = getpass.getpass("New password (min 12 chars, letters and digits): ")
    second = getpass.getpass("Repeat new password: ")

    if first != second:
        conn.close()
        print("[-] Passwords do not match. Nothing was changed.")
        sys.exit(1)
    if len(first) < 12 or not re.search(r"[A-Za-z]", first) or not re.search(r"\d", first):
        conn.close()
        print("[-] Password must be at least 12 characters and contain letters and digits. Nothing was changed.")
        sys.exit(1)

    backup_path = f"{DATABASE_PATH}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(DATABASE_PATH, backup_path)
    print(f"[+] Backup created: {backup_path}")

    try:
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
            (generate_password_hash(first), admin["id"]),
        )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        print(f"[-] Update failed and was rolled back: {exc}")
        sys.exit(1)
    finally:
        conn.close()

    print("[+] Admin password updated successfully.")


if __name__ == "__main__":
    main()
