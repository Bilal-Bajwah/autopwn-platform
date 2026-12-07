"""Route audit: confirms that every non-public route rejects anonymous access."""

import re

import app as autopwn

PUBLIC = {
    "/", "/api/health", "/dashboard", "/api/login", "/api/login/2fa", "/api/forgot-password",
    "/api/reset-password/<token>", "/api/verify-email/<token>",
    "/home", "/contact/submit",
}

client = autopwn.app.test_client()
problems = 0
for rule in sorted(autopwn.app.url_map.iter_rules(), key=lambda r: r.rule):
    if rule.endpoint == "static":
        continue
    methods = sorted(m for m in rule.methods if m in ("GET", "POST", "PUT", "PATCH", "DELETE"))
    path = re.sub(r"<(?:[a-z]+:)?[^>]+>", "1", rule.rule)
    for method in methods:
        if rule.rule in PUBLIC:
            print(f"PUBLIC   {method:6} {rule.rule}")
            continue
        body = {} if method in ("POST", "PUT", "PATCH") else None
        response = client.open(path, method=method, json=body)
        ok = response.status_code in (401, 403)
        problems += 0 if ok else 1
        print(f"{'OK' if ok else 'REVIEW':8} {method:6} {rule.rule} -> {response.status_code}")

print()
if problems:
    print(f"[-] {problems} route(s) need review.")
else:
    print("[+] Every non-public route rejects anonymous access.")
