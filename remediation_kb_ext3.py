"""m9b: remediation bases for finding types built from f-strings in scanner/webvuln_scan.py.
Pure data module. The base name is the finding type with the bracket part or the
text after the colon removed."""
from remediation_kb_ext2 import _pick, _refs


def apply(entries, aliases, e):
    eff = lambda *w: _pick(entries, "effort", list(w))
    pri = lambda *w: _pick(entries, "priority", list(w))
    R = lambda *p: _refs(entries, list(p))
    OWASP = ("OWASP Top 10:2025", "https://owasp.org/Top10/")

    entries.setdefault("Outdated PHP version", e(
        "The PHP version announced by the server is in a range with publicly known vulnerabilities (see the CVE in the finding).",
        "Attackers can use public exploits or crash the service, and unsupported PHP branches never receive new fixes.",
        ["Upgrade PHP to a currently supported release, or install the patched package from your operating system vendor.",
         "Hide the version: set expose_php = Off so the X-Powered-By header is not sent.",
         "Check the package changelog, because distributions often backport fixes without changing the version number.",
         "Subscribe to PHP security announcements and patch on a fixed schedule."],
        {"php": "; php.ini\nexpose_php = Off",
         "bash": "php -v\nsudo apt update && sudo apt install --only-upgrade php"},
        "Run php -v and curl -sI http://HOST/ | grep -i x-powered-by: the version must be supported and the header must be gone.",
        eff("medium", "low"), pri("high", "medium"),
        R(("PHP supported versions", "https://www.php.net/supported-versions.php"), OWASP)))

    entries.setdefault("Vulnerable JavaScript library", e(
        "A front-end JavaScript library with known vulnerabilities is loaded by the page.",
        "Attackers can abuse the library flaw for cross-site scripting or prototype pollution in the browsers of your users.",
        ["Upgrade the library to a fixed version and remove copies you do not use.",
         "Track dependencies with npm audit or a software composition analysis tool in your build.",
         "Load third-party scripts with Subresource Integrity or host them yourself."],
        {"bash": "npm audit\nnpm install jquery@latest",
         "html": "<script src=\"/static/jquery.min.js\" integrity=\"sha384-...\" crossorigin=\"anonymous\"></script>"},
        "Reload the page and confirm the library version in the browser console, then re-run the scan.",
        eff("low", "medium"), pri("medium"),
        R(("npm audit", "https://docs.npmjs.com/cli/commands/npm-audit"), OWASP)))

    entries.setdefault("Exposed dependency manifest", e(
        "A dependency or build file such as package.json, composer.json or requirements.txt can be downloaded from the web server.",
        "Attackers learn exact library versions and can pick matching exploits.",
        ["Keep manifests and lock files outside the public web root, or deploy only the built output.",
         "Deny access to these files in the web server configuration.",
         "Remove development files from production images and release archives."],
        {"nginx": r"""location ~* /(package(-lock)?\.json|composer\.(json|lock)|requirements\.txt|Gemfile(\.lock)?|yarn\.lock)$ {
    deny all;
}"""},
        "Request the file again: it must return 403 or 404.",
        eff("low"), pri("medium"),
        R(OWASP)))

    entries.setdefault("End-of-life CMS version", e(
        "The content management system is a version that no longer receives security updates.",
        "Known flaws stay open forever and are widely exploited, often through plugins and themes.",
        ["Upgrade the CMS core to a supported release and update all plugins and themes.",
         "Remove plugins and themes you do not use.",
         "Enable automatic security updates and restrict the admin area by IP or with two-factor authentication."],
        {"bash": "wp core update && wp plugin update --all"},
        "Check the CMS dashboard or wp core version and confirm it is a supported release, then re-run the scan.",
        eff("medium", "high"), pri("high"),
        R(OWASP)))

    entries.setdefault("CMS version disclosure", e(
        "The site reveals the exact CMS version in meta tags, readme files or version strings in asset URLs.",
        "Attackers can match the version to known vulnerabilities without sending any attack.",
        ["Remove the generator meta tag and version query strings from assets.",
         "Delete readme, license and changelog files from the web root.",
         "Keep the CMS updated, because hiding the version is only an extra layer."],
        {"php": "// WordPress functions.php\nremove_action('wp_head', 'wp_generator');"},
        "View the page source and request /readme.html: no version must be visible.",
        eff("low"), pri("low"),
        R(OWASP)))

    entries.setdefault("Weak TLS certificate signature", e(
        "The certificate is signed with a weak algorithm such as SHA-1 or MD5, or uses a short key.",
        "Forged certificates become feasible, which allows man-in-the-middle interception.",
        ["Issue a new certificate signed with SHA-256 or stronger.",
         "Use RSA 2048 bits or more, or ECDSA P-256.",
         "Replace the certificate on every service that uses it and then revoke the old one."],
        {"bash": "openssl req -new -newkey rsa:2048 -nodes -sha256 -keyout server.key -out server.csr"},
        "Run: openssl s_client -connect HOST:443 </dev/null | openssl x509 -noout -text | grep 'Signature Algorithm'",
        eff("low"), pri("medium"),
        R(("Mozilla TLS guidance", "https://wiki.mozilla.org/Security/Server_Side_TLS"))))

    entries.setdefault("Deprecated TLS protocol enabled", e(
        "The server still accepts SSLv3, TLS 1.0 or TLS 1.1, which are obsolete and have known attacks.",
        "Attackers can downgrade connections and use flaws such as POODLE or BEAST to read encrypted traffic.",
        ["Allow only TLS 1.2 and TLS 1.3.",
         "Restart the service and test with a TLS scanner."],
        {"nginx": "ssl_protocols TLSv1.2 TLSv1.3;",
         "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
        "Run: openssl s_client -connect HOST:443 -tls1 : the handshake must fail.",
        eff("low"), pri("medium"),
        R(("Mozilla TLS guidance", "https://wiki.mozilla.org/Security/Server_Side_TLS"))))

    entries.setdefault("Weak TLS cipher accepted", e(
        "The server accepts weak cipher suites such as RC4, 3DES, export-grade or NULL ciphers.",
        "Traffic encrypted with these ciphers can be decrypted or tampered with.",
        ["Disable weak ciphers and allow only modern AEAD suites with forward secrecy.",
         "Follow a maintained configuration profile instead of hand-picked lists."],
        {"nginx": "ssl_prefer_server_ciphers on;\nssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;",
         "apache": "SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20"},
        "Run: nmap --script ssl-enum-ciphers -p 443 HOST and confirm no weak cipher is listed.",
        eff("low"), pri("medium"),
        R(("Mozilla TLS guidance", "https://wiki.mozilla.org/Security/Server_Side_TLS"))))

    entries.setdefault("Mixed content", e(
        "An HTTPS page loads active content such as scripts or frames over plain HTTP.",
        "A network attacker can replace the HTTP resource and run code inside the secure page.",
        ["Load every resource over HTTPS, using https:// or relative URLs.",
         "Add the Content-Security-Policy directive upgrade-insecure-requests as a safety net.",
         "Fix the source of the insecure URL in templates or the database."],
        {"nginx": "add_header Content-Security-Policy \"upgrade-insecure-requests\" always;"},
        "Open the page with the browser developer tools console: no mixed content warnings must remain.",
        eff("low"), pri("medium"),
        R(("MDN mixed content", "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"))))

    entries.setdefault("Sensitive file exposed", e(
        "A file that should never be public (configuration, backup, version control data or environment file) can be downloaded.",
        "It can leak passwords, API keys and source code, which often leads to a full compromise.",
        ["Remove the file from the web root and rotate every secret that was inside it.",
         "Deny access to dotfiles and backup extensions in the web server configuration.",
         "Keep secrets in environment variables or a secret manager, not in the document root."],
        {"nginx": r"""location ~ /\.(?!well-known) { deny all; }
location ~* \.(bak|old|orig|sql|swp|zip|tar\.gz)$ { deny all; }"""},
        "Request the same URL again: it must return 403 or 404, and the old secrets must be invalid.",
        eff("low"), pri("high"),
        R(OWASP)))

    entries.setdefault("Debug mode enabled", e(
        "The application runs with debug mode on, so errors show stack traces, settings or an interactive console.",
        "Attackers read source paths and secrets from error pages, and some debug consoles allow code execution.",
        ["Turn debug mode off in production using the framework setting.",
         "Show a generic error page to users and write details to a log file.",
         "Use separate configuration for development and production."],
        {"python": "# Django settings.py\nDEBUG = False\n# Flask\napp.run(debug=False)",
         "php": "// Laravel .env\nAPP_DEBUG=false"},
        "Trigger an error (for example a missing page): only a generic message may be shown.",
        eff("low"), pri("high"),
        R(OWASP)))

    entries.setdefault("Mass Assignment", e(
        "The application copies request fields directly onto a model, so a user can set fields such as role or is_admin.",
        "Attackers can escalate privileges or change protected data by adding extra fields to a request.",
        ["Allow-list the fields each endpoint may set and ignore everything else.",
         "Use separate input schemas (DTOs or serializers) instead of binding the request to the model.",
         "Never accept role, permission or ownership fields from the client."],
        {"python": "ALLOWED = {\"name\", \"email\"}\ndata = {k: v for k, v in request.json.items() if k in ALLOWED}\nuser.update(**data)"},
        "Send a request with an extra field such as role=admin: it must be ignored or rejected.",
        eff("low", "medium"), pri("high"),
        R(("OWASP Mass Assignment cheat sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html"))))

    if "End-of-life web server software" in entries:
        entries.setdefault("Vulnerable web server version", entries["End-of-life web server software"])
