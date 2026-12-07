"""m9a: remediation bases for finding types that the scanner builds from variables
(end-of-life server banners, TLS verification labels, debug interfaces, WAF).
Pure data module, applied at the end of remediation_kb_ext.py."""

TLS_LABELS = ['Expired TLS certificate', 'Self-signed TLS certificate', 'TLS certificate hostname mismatch', 'TLS certificate not yet valid', 'TLS certificate validation failure', 'Untrusted TLS certificate issuer']


def _pick(entries, field, wanted):
    seen = [v[field] for v in entries.values() if field in v]
    for w in wanted:
        if w in seen:
            return w
    return seen[0] if seen else wanted[0]


def _refs(entries, pairs):
    sample = next((v["references"] for v in entries.values() if v.get("references")), [])
    if sample and isinstance(sample[0], dict):
        keys = list(sample[0].keys())
        urlk = next((k for k in keys if "url" in k.lower() or "link" in k.lower()), keys[-1])
        titk = next((k for k in keys if k != urlk), urlk)
        return [{titk: t, urlk: u} for t, u in pairs]
    if sample and isinstance(sample[0], (list, tuple)):
        return [(t, u) for t, u in pairs]
    return [f"{t} - {u}" for t, u in pairs]


def apply(entries, aliases, e):
    eff = lambda *w: _pick(entries, "effort", list(w))
    pri = lambda *w: _pick(entries, "priority", list(w))

    entries.setdefault("End-of-life web server software", e(
        "The web server software is end-of-life or is a version with known vulnerabilities, so it no longer receives security fixes.",
        "Public exploits for known flaws may work against it, and newly found flaws will never be patched.",
        ["Upgrade to a currently supported release, or to the maintained package from your operating system vendor.",
         "Hide the exact version in the Server header so scanners and attackers learn less.",
         "Until the upgrade is done, restrict access with a firewall or place the server behind a patched reverse proxy.",
         "Subscribe to the vendor security advisories and patch on a fixed schedule."],
        {"apache": "ServerTokens Prod\nServerSignature Off",
         "bash": "sudo apt update && sudo apt install --only-upgrade apache2"},
        "Run: curl -sI http://HOST/ | grep -i '^Server:' and confirm the version is supported and not listed in vendor advisories.",
        eff("high", "medium"), pri("high", "medium"),
        _refs(entries, [("Apache HTTP Server security reports", "https://httpd.apache.org/security_report.html"),
                        ("OWASP Top 10", "https://owasp.org/Top10/")])))
    aliases.setdefault("Vulnerable web server version", "End-of-life web server software")

    entries.setdefault("Debug interface exposed", e(
        "A diagnostic page such as phpinfo() is reachable from the network and discloses the full server configuration.",
        "Attackers learn PHP and module versions, file paths, environment variables and settings, which makes targeted attacks easier.",
        ["Delete the diagnostic file from the web root, or deny access to it.",
         "Turn off expose_php and display_errors in production.",
         "Keep debug tools only on development machines or behind authentication and an IP allow-list."],
        {"apache": "<FilesMatch \"^(phpinfo|info|test)\\.php$\">\n    Require all denied\n</FilesMatch>",
         "php": "; php.ini\nexpose_php = Off\ndisplay_errors = Off"},
        "Request the old URL again: it must return 403 or 404, and curl -sI must no longer show an X-Powered-By header.",
        eff("low"), pri("medium", "high"),
        _refs(entries, [("PHP security manual", "https://www.php.net/manual/en/security.php"),
                        ("OWASP Security Misconfiguration", "https://owasp.org/Top10/")])))

    entries.setdefault("WAF detected", e(
        "A web application firewall was identified in front of the target. This is informational, not a flaw.",
        "A WAF can hide or block some probes, so scan results may under-report real weaknesses behind it.",
        ["Treat the WAF as an extra layer only; fix the underlying vulnerabilities in the application.",
         "Tune and review WAF rules regularly and keep it in blocking mode with logging.",
         "Run authorized tests from an allow-listed address so the WAF does not hide real issues."],
        {"bash": "# Informational finding: confirm in your WAF vendor dashboard that\n"
                 "# rules are current, in blocking mode, and that blocked requests are logged."},
        "Confirm in the WAF dashboard that rules are current and that blocked requests are logged.",
        eff("low"), pri("low"),
        _refs(entries, [("OWASP WAF guidance", "https://owasp.org/www-community/Web_Application_Firewall")])))

    entries.setdefault("TLS certificate problem", e(
        "The TLS certificate cannot be verified by clients (untrusted issuer, wrong hostname, incomplete chain or similar).",
        "Users see browser warnings and learn to ignore them, and clients that skip validation can be attacked with man-in-the-middle interception.",
        ["Install a certificate from a trusted certificate authority with the complete chain.",
         "Make sure the certificate Subject Alternative Names match the hostname or IP used to reach the server.",
         "Automate renewal so the certificate never expires unnoticed."],
        {"nginx": "ssl_certificate     /etc/ssl/fullchain.pem;\nssl_certificate_key /etc/ssl/privkey.pem;",
         "bash": "sudo certbot --nginx -d example.com"},
        "Run: openssl s_client -connect HOST:443 -servername HOST </dev/null | grep 'Verify return code' and expect 0 (ok).",
        eff("low", "medium"), pri("medium"),
        _refs(entries, [("Mozilla TLS guidance", "https://wiki.mozilla.org/Security/Server_Side_TLS"),
                        ("Let's Encrypt documentation", "https://letsencrypt.org/docs/")])))
    for lab in TLS_LABELS:
        aliases.setdefault(lab, "TLS certificate problem")
