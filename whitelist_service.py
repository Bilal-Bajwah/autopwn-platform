"""
whitelist_service.py - Safe creation of whitelist entries.

  * validate_whitelist_entry()      validates an IP or CIDR range typed by an administrator
  * resolve_whitelist_addresses()   turns an approved request target into IP addresses
  * store_whitelist_entries()       stores addresses linked to the authorizing request
  * whitelist_authorized_target()   resolve and store in one step

Forbidden ranges (loopback, link-local, multicast, unspecified) can never be whitelisted.
Domains are whitelisted by the addresses they resolve to at approval time.
"""

import ipaddress
from datetime import datetime
from urllib.parse import urlparse

import dns.exception
import dns.resolver

FORBIDDEN_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8",
        "::1/128", "fe80::/10", "ff00::/8", "::/128",
    )
)
MIN_IPV4_PREFIX = 16
MIN_IPV6_PREFIX = 48
DNS_LIFETIME_SECONDS = 10
MAX_RESOLVED_ADDRESSES = 8


class WhitelistError(ValueError):
    """Raised when a target cannot be whitelisted safely."""


def _forbidden_reason(network):
    for blocked in FORBIDDEN_NETWORKS:
        if network.version == blocked.version and network.overlaps(blocked):
            return f"{network} overlaps a forbidden range ({blocked})"
    return None


def validate_whitelist_entry(value):
    """Returns the normalized IP or CIDR string, or raises WhitelistError."""
    if not isinstance(value, str) or not value.strip():
        raise WhitelistError("An IP address or CIDR range is required")
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise WhitelistError("Enter a valid IP address or CIDR range (for example 192.168.147.0/24)")

    reason = _forbidden_reason(network)
    if reason:
        raise WhitelistError(reason)

    minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
    if network.prefixlen < minimum:
        raise WhitelistError(f"The range is too broad; use a prefix of /{minimum} or longer")

    return str(network.network_address) if network.num_addresses == 1 else str(network)


def _hostname(target):
    candidate = target.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    return urlparse(candidate).hostname or ""


def resolve_whitelist_addresses(target):
    """Returns the IP addresses an approved target stands for, or raises WhitelistError."""
    candidate = (target or "").strip()
    try:
        addresses = [str(ipaddress.ip_address(candidate))]
    except ValueError:
        domain = _hostname(candidate)
        if not domain:
            raise WhitelistError("The target is not a valid IP address or domain name")
        try:
            answers = dns.resolver.resolve(domain, "A", lifetime=DNS_LIFETIME_SECONDS)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.resolver.NoNameservers, dns.exception.Timeout):
            raise WhitelistError(
                f"The domain {domain} does not resolve to an IPv4 address; "
                "add its addresses to the whitelist manually")
        addresses = sorted({str(record) for record in answers})
        if not addresses:
            raise WhitelistError(f"The domain {domain} does not resolve to an IPv4 address")
        if len(addresses) > MAX_RESOLVED_ADDRESSES:
            raise WhitelistError(
                f"The domain {domain} resolves to {len(addresses)} addresses; "
                "too many to whitelist automatically")

    for address in addresses:
        reason = _forbidden_reason(ipaddress.ip_network(address))
        if reason:
            raise WhitelistError(f"{candidate} resolves to {address}, which is not allowed: {reason}")
    return addresses


def store_whitelist_entries(conn, addresses, target, user_id, request_id):
    """
    Stores the addresses in the caller's transaction, linked to the authorizing request so that
    expiry and revocation follow the request. Manual (unlinked) entries are never overwritten.
    """
    stamp = datetime.utcnow().isoformat()
    note = f"Authorization request #{request_id}: {target}"
    for address in addresses:
        conn.execute(
            """
            INSERT INTO whitelisted_targets (ip_or_cidr, added_at, note, user_id, authorization_request_id)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ip_or_cidr) DO UPDATE SET
                note = excluded.note,
                user_id = excluded.user_id,
                authorization_request_id = excluded.authorization_request_id
            WHERE whitelisted_targets.authorization_request_id IS NOT NULL
            """,
            (address, stamp, note, user_id, request_id),
        )


def whitelist_authorized_target(conn, target, user_id, request_id):
    """Resolves the target, then stores its addresses. Returns the list of addresses."""
    addresses = resolve_whitelist_addresses(target)
    store_whitelist_entries(conn, addresses, target, user_id, request_id)
    return addresses
