"""Whitelist management and authorization checks for scan targets (IP addresses and CIDR ranges)."""

import ipaddress
from database import get_connection
from datetime import datetime
import sqlite3


def add_whitelisted_target(ip_or_cidr, note=""):
    """Add an IP or CIDR range to the whitelist."""
    conn = get_connection()
    c = conn.cursor()
    try:
        c.execute(
            "INSERT INTO whitelisted_targets (ip_or_cidr, added_at, note) VALUES (?, ?, ?)",
            (ip_or_cidr, datetime.utcnow().isoformat(), note)
        )
        conn.commit()
        result = True
    except Exception as e:
        result = False
        print(f"[!] Error adding whitelist entry: {e}")
    finally:
        conn.close()
    return result


def get_whitelisted_targets():
    """
    Returns every whitelist row together with the expiry and decision of the
    authorization request that created it (both are None for manual entries).
    """
    conn = get_connection()
    try:
        try:
            rows = conn.execute(
                """
                SELECT w.*, ar.expires_at AS expires_at, ar.decision AS request_decision
                FROM whitelisted_targets w
                LEFT JOIN authorization_requests ar ON ar.id = w.authorization_request_id
                ORDER BY w.id
                """
            ).fetchall()
        except sqlite3.OperationalError:
            rows = conn.execute("SELECT * FROM whitelisted_targets ORDER BY id").fetchall()
    finally:
        conn.close()
    return [dict(row) for row in rows]


def entry_is_active(entry):
    """Manual entries never expire; request-linked entries need an approved, unexpired request."""
    if entry.get("authorization_request_id") is None:
        return True
    if entry.get("request_decision") not in ("auto_approved", "admin_approved"):
        return False
    expires_at = entry.get("expires_at")
    return not expires_at or expires_at > datetime.utcnow().isoformat()


def is_ip_whitelisted(target_ip):
    """
    Checks whether target_ip falls inside any active whitelisted IP or CIDR range.
    Expired or revoked authorizations no longer count. Returns True/False.
    """
    try:
        target = ipaddress.ip_address(target_ip)
    except ValueError:
        return False  # not even a valid IP

    for entry in get_whitelisted_targets():
        if not entry_is_active(entry):
            continue
        try:
            network = ipaddress.ip_network(entry["ip_or_cidr"], strict=False)
        except ValueError:
            continue  # skip malformed entries
        if target in network:
            return True

    return False


if __name__ == "__main__":
    print("[+] ./scanner/authorization.py loaded successfully")
    print("Available functions/classes:", [x for x in dir() if not x.startswith("_")])
