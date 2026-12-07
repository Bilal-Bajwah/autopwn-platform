"""
Curated vulnerability lookup table.
Matches (service_name/product, version) combinations to known CVEs.
This is intentionally a small, hand-picked list focused on
well-documented Metasploitable2 vulnerabilities for lab use.
"""

import re

# Each entry: match rules + CVE info.
# "product_contains" and "version_exact" (or "version_contains") are used
# for simple, readable matching logic.
VULN_LOOKUP_TABLE = [
    {
        "product_contains": "vsftpd",
        "version_exact": "2.3.4",
        "cve_id": "CVE-2011-2523",
        "description": "vsftpd 2.3.4 contains a backdoor that was inserted into the source code, allowing remote command execution via a crafted username.",
        "severity": "Critical"
    },
    {
        "product_contains": "unrealircd",
        "version_exact": "",
        "cve_id": "CVE-2010-2075",
        "description": "UnrealIRCd contains a backdoor in certain downloadable versions, allowing remote command execution.",
        "severity": "Critical"
    },
    {
        "product_contains": "distcc",
        "version_exact": "",
        "cve_id": "CVE-2004-2687",
        "description": "distccd allows remote command execution when improperly configured to accept connections from untrusted networks.",
        "severity": "Critical"
    },
    {
        "product_contains": "samba",
        "version_contains": "3.",
        "cve_id": "CVE-2007-2447",
        "description": "Samba 'username map script' vulnerability allows remote command execution via shell metacharacters.",
        "severity": "Critical"
    },
    {
        "product_contains": "openssh",
        "version_contains": "4.7",
        "cve_id": "CVE-2008-5161",
        "description": "OpenSSH versions vulnerable to a CBC mode plaintext recovery attack (informational; low practical impact).",
        "severity": "Low"
    },
    {
        "product_contains": "apache httpd",
        "version_contains": "2.2.8",
        "cve_id": "CVE-2011-3192",
        "description": "Apache HTTP Server Range header denial-of-service vulnerability.",
        "severity": "Medium"
    },
    {
        "product_contains": "proftpd",
        "version_contains": "1.3.1",
        "cve_id": "CVE-2010-4221",
        "description": "ProFTPD contains a stack buffer overflow vulnerability exploitable via a crafted telnet IAC sequence.",
        "severity": "High"
    },
    {
        "product_contains": "mysql",
        "version_contains": "5.0",
        "cve_id": "CVE-2012-2122",
        "description": "MySQL authentication bypass vulnerability due to improper handling of memcmp() return values.",
        "severity": "High"
    },
    {
        "product_contains": "postgresql",
        "version_contains": "8.3",
        "cve_id": "CVE-2013-1899",
        "description": "PostgreSQL allows unauthenticated attackers to cause a denial of service via a crafted connection request.",
        "severity": "Medium"
    },
    {
        "product_contains": "metasploitable root shell",
        "version_exact": "",
        "cve_id": "N/A - Intentional Backdoor",
        "description": "Port 1524 is an intentional backdoor shell built into Metasploitable2 for training purposes (ingreslock).",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12"},
        "cve_id": "CVE-2026-109618",
        "description": "PHP2Shell: an oversized request can leave PHP in an out-of-memory state while internal request data is only partially initialized, and cleanup treats it as valid, leading to remote code execution.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12"},
        "cve_id": "CVE-2026-109619",
        "description": "PHP2Shell: a stale global-state memory corruption issue that can be used to achieve remote code execution.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.36", "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13"},
        "cve_id": "CVE-2026-115560",
        "description": "Session serializer mismatch allowing remote code execution, file modification, session corruption or denial-of-service when an attacker can influence session data.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.36", "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13"},
        "cve_id": "CVE-2026-129289",
        "description": "PHP-FPM request smuggling through an unread HTTP request body on a reused FastCGI connection, allowing an attacker to manipulate how a later request is processed.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.5": "8.5.13"},
        "cve_id": "CVE-2026-129182",
        "description": "Use-after-free from repopulating the last fatal-error backtrace after shutdown; PHP has not demonstrated code execution through this path, but it is fixed as a precaution.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.5": "8.5.13"},
        "cve_id": "CVE-2026-129474",
        "description": "Use-after-free in magic method backtraces that can lead to remote code execution on PHP 8.5; exploitation depends on the application and requires control over enough request data.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.36", "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13"},
        "cve_id": "CVE-2026-129496",
        "description": "Timezone cache use-after-free that can lead to remote code execution.",
        "severity": "Critical"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.36", "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13"},
        "cve_id": "CVE-2026-129291",
        "description": "Use-after-free in PHP-FPM's epoll event handling that can allow local privilege escalation.",
        "severity": "High"
    },
    {
        "product_contains": "php",
        "version_below_branches": {"8.2": "8.2.36", "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13"},
        "cve_id": "CVE-2026-126714",
        "description": "phpAfterShell: a critical flaw that can let a remote attacker run arbitrary code on an affected server, fixed in the same November 2026 PHP security release.",
        "severity": "Critical"
    },
]


def _parse_php_version(v):
    """Parse a dotted version string like '8.4.26' into a (major, minor,
    patch) tuple of ints. Returns None on anything unparsable, so a
    missing or garbled version can never produce a false match.
    """
    if not v:
        return None
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", str(v).strip())
    if not m:
        return None
    major, minor, patch = m.groups()
    return (int(major), int(minor), int(patch or 0))


def find_matches(product, version, service_name=""):
    """
    Checks a given (product, version, service_name) against the lookup table.
    Returns a list of matching vulnerability dicts (usually 0 or 1 match).
    Matching is case-insensitive and tolerant of partial version strings.
    """
    matches = []
    product_l = (product or "").lower()
    service_l = (service_name or "").lower()
    version_l = (version or "").lower()

    search_text = f"{product_l} {service_l}"

    for entry in VULN_LOOKUP_TABLE:
        if entry["product_contains"] not in search_text:
            continue

        version_exact = entry.get("version_exact")
        version_contains = entry.get("version_contains")
        version_below_branches = entry.get("version_below_branches")

        if version_exact is not None and version_exact != "":
            if version_exact.lower() != version_l:
                continue
        elif version_contains:
            if version_contains.lower() not in version_l:
                continue
        elif version_below_branches:
            # Range-based match: vulnerable if the reported version is
            # below the fixed version for its own major.minor branch.
            parsed = _parse_php_version(version)
            if parsed is None:
                continue
            branch = f"{parsed[0]}.{parsed[1]}"
            fixed = version_below_branches.get(branch)
            if fixed is None:
                continue
            fixed_parsed = _parse_php_version(fixed)
            if fixed_parsed is None or parsed >= fixed_parsed:
                continue
        # if both version_exact=="" and no version_contains, match regardless of version

        matches.append({
            "cve_id": entry["cve_id"],
            "description": entry["description"],
            "severity": entry["severity"]
        })

    return matches


if __name__ == "__main__":
    print("[+] ./scanner/vuln_database.py loaded successfully")
    print("Available functions/classes:", [x for x in dir() if not x.startswith("_")])
