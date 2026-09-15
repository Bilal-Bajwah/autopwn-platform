"""
Curated vulnerability lookup table.
Matches (service_name/product, version) combinations to known CVEs.
This is intentionally a small, hand-picked list focused on
well-documented Metasploitable2 vulnerabilities for lab use.
"""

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
]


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

        if version_exact is not None and version_exact != "":
            if version_exact.lower() != version_l:
                continue
        elif version_contains:
            if version_contains.lower() not in version_l:
                continue
        # if both version_exact=="" and no version_contains, match regardless of version

        matches.append({
            "cve_id": entry["cve_id"],
            "description": entry["description"],
            "severity": entry["severity"]
        })

    return matches
