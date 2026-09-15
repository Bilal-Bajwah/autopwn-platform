import ipaddress
from database import get_connection
from datetime import datetime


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
    conn = get_connection()
    c = conn.cursor()
    rows = c.execute("SELECT * FROM whitelisted_targets").fetchall()
    conn.close()
    return [dict(row) for row in rows]


def is_ip_whitelisted(target_ip):
    """
    Checks whether target_ip falls inside any whitelisted IP or CIDR range.
    Returns True/False.
    """
    try:
        target = ipaddress.ip_address(target_ip)
    except ValueError:
        return False  # not even a valid IP

    whitelisted = get_whitelisted_targets()

    for entry in whitelisted:
        cidr_or_ip = entry["ip_or_cidr"]
        try:
            network = ipaddress.ip_network(cidr_or_ip, strict=False)
            if target in network:
                return True
        except ValueError:
            continue  # skip malformed entries

    return False
