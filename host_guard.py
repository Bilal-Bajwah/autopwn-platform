"""
host_guard.py - Keeps the platform from assessing or changing the machine it runs on.

Authorizing a target never makes it safe to point the scanner and the remediation engine at
the platform host itself, so every address of this machine is refused. Set
AUTOPWN_ALLOW_SELF_TARGET=1 to switch the guard off for a deliberate self-test.
"""

import ipaddress
import os
import re
import subprocess
import time

_CACHE_SECONDS = 60
_cache = {"stamp": 0.0, "addresses": frozenset()}
_ADDRESS_PATTERN = re.compile(r"\binet6?\s+([0-9a-fA-F:.]+)/\d+")


def _read_addresses():
    """Returns every IP address configured on this machine (empty when it cannot be read)."""
    try:
        output = subprocess.run(
            ["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=3
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    addresses = set()
    for match in _ADDRESS_PATTERN.finditer(output):
        try:
            addresses.add(str(ipaddress.ip_address(match.group(1))))
        except ValueError:
            continue
    return frozenset(addresses)


def local_addresses():
    now = time.monotonic()
    if not _cache["addresses"] or now - _cache["stamp"] > _CACHE_SECONDS:
        _cache["addresses"] = _read_addresses()
        _cache["stamp"] = now
    return _cache["addresses"]


def is_platform_host(address):
    """True when the address belongs to the machine the platform runs on."""
    if os.environ.get("AUTOPWN_ALLOW_SELF_TARGET") == "1":
        return False
    try:
        candidate = str(ipaddress.ip_address(str(address).strip()))
    except ValueError:
        return False
    return candidate in local_addresses()
