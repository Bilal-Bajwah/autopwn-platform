#!/usr/bin/env python3
"""Operator tool: switches off two-factor authentication for one account.

Use it only from the server console when an administrator lost the phone and
the recovery codes. Usage: python3 reset_two_factor.py admin@example.com
"""
import os
import shutil
import sqlite3
import sys
from datetime import datetime

from config import DATABASE_PATH


def remove_two_factor(conn, user_id):
    cursor = conn.execute("DELETE FROM two_factor WHERE user_id = ?", (user_id,))
    return cursor.rowcount


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 reset_two_factor.py <account e-mail>")
        sys.exit(1)
    email = sys.argv[1].strip().lower()
    if not os.path.exists(DATABASE_PATH):
        print("[-] Database not found at " + DATABASE_PATH)
        sys.exit(1)

    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    user = conn.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()
    if user is None:
        conn.close()
        print("[-] No account with that e-mail. Nothing was changed.")
        sys.exit(1)

    print("[+] Account: %s (id %d)" % (user["email"], user["id"]))
    answer = input("Type RESET to switch off two-factor authentication for this account: ")
    if answer.strip() != "RESET":
        conn.close()
        print("[-] Cancelled. Nothing was changed.")
        sys.exit(1)

    backup_path = "%s.bak-%s" % (DATABASE_PATH, datetime.now().strftime("%Y%m%d-%H%M%S"))
    shutil.copy2(DATABASE_PATH, backup_path)
    print("[+] Backup created: " + backup_path)

    try:
        removed = remove_two_factor(conn, user["id"])
        conn.execute(
            "INSERT INTO audit_log (event_type, user_id, reason, decided_by) VALUES (?, ?, ?, ?)",
            ("two_factor_reset_by_operator", user["id"], "Switched off from the server console", "operator"))
        conn.commit()
    except sqlite3.OperationalError as exc:
        conn.rollback()
        print("[-] Nothing to reset or the update failed: %s" % exc)
        sys.exit(1)
    finally:
        conn.close()

    if removed:
        print("[+] Two-factor authentication is now off for this account.")
    else:
        print("[+] This account had no two-factor settings. Nothing to change.")


if __name__ == "__main__":
    main()
