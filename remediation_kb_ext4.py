"""m9t: remediation entries for the two perimeter/firewall resilience checks."""
from remediation_kb_ext2 import _pick, _refs


def apply(entries, aliases, e):
    eff = lambda *w: _pick(entries, "effort", list(w))
    pri = lambda *w: _pick(entries, "priority", list(w))
    R = lambda *p: _refs(entries, list(p))

    entries.setdefault("IP Spoofing Header Trust", e(
        "Access control or rate limiting trusts a client-supplied header (such as X-Forwarded-For) instead of the real connection source, so a client can claim to be a different or trusted IP.",
        "An attacker can bypass IP-based access restrictions or rate limits simply by setting a header, since the application never verifies the claimed address.",
        ["Only trust forwarded-IP headers when they are set by your own reverse proxy or load balancer, and strip/override them at the network edge for any other source.",
         "Configure the web framework or proxy to read the client IP from the trusted proxy chain only, not from an arbitrary client-supplied header.",
         "Never use a client-supplied IP header as the sole input to an authorization decision."],
        {"nginx": "# at the edge-facing proxy only:\nreal_ip_header X-Forwarded-For;\nset_real_ip_from 10.0.0.0/8;  # trusted proxy network ONLY",
         "flask": "# do not do: ip = request.headers.get('X-Forwarded-For')\n"
                  "# instead, configure ProxyFix with a known number of trusted proxies:\n"
                  "from werkzeug.middleware.proxy_fix import ProxyFix\n"
                  "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)"},
        "Resend the same blocked request with a spoofed X-Forwarded-For/X-Real-IP header: it must still be denied.",
        eff("low", "medium"), pri("high"),
        R(("OWASP Top 10:2025", "https://owasp.org/Top10/"),
          ("CWE-290: Authentication Bypass by Spoofing", "https://cwe.mitre.org/data/definitions/290.html"))))

    entries.setdefault("Rate Limit Bypass", e(
        "The rate limiter keys on a client-supplied header rather than the verified connection source, so rotating that header lets one client avoid being throttled.",
        "Attackers can run brute-force, scraping or denial-of-service style traffic past the intended request limits by changing a header on each request.",
        ["Key rate limiting on the verified connection IP (after trusted-proxy normalization), not on a client-supplied header.",
         "Add a secondary limiting dimension that cannot be freely rotated, such as an authenticated session or API key.",
         "Monitor for many distinct claimed IPs from the same underlying connection or user-agent/session, which itself is a sign of this bypass being attempted."],
        {"nginx": "limit_req_zone $binary_remote_addr zone=perclient:10m rate=5r/s;  # keys on real client IP, not a header"},
        "Repeat the same burst of requests rotating a spoofed IP header: the throttling rate must not drop compared to a constant-source control burst.",
        eff("low", "medium"), pri("medium"),
        R(("OWASP API Security Top 10 - Unrestricted Resource Consumption", "https://owasp.org/www-project-api-security/"))))
