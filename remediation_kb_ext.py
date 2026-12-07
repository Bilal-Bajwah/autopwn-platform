"""Extended remediation entries for AutoPwn Platform (pure data module).

Variant finding types (for example the three SQL injection flavours) share
one base entry through ALIASES or through automatic parenthetical stripping
in remediation_kb.get_remediation().
"""


def _e(summary, impact, steps, snippets, verify, effort, priority, refs):
    return {"summary": summary, "impact": impact, "steps": steps,
            "snippets": snippets, "verify": verify, "effort": effort,
            "priority": priority, "references": refs}


ALIASES = {
    "Unhandled Edge Case DoS": "Unhandled Exception Handling",
    "Unhandled Exception Crash": "Unhandled Exception Handling",
    "Unhandled exception on malformed input": "Unhandled Exception Handling",
    "Weak TLS cipher negotiated (short key)": "Weak TLS Configuration",
    "Weak TLS key size": "Weak TLS Configuration",
}

EXTRA_ENTRIES = {
    "Broken Function-Level Authorization": _e(
        "Privileged functions or admin endpoints can be called by an unauthenticated or low-privileged user.",
        "Attackers can perform administrative actions such as creating users, changing roles or deleting data.",
        ["Enforce authorization on the server for every function and deny by default.",
         "Centralize role checks in a decorator or middleware instead of only hiding links in the UI.",
         "Log and alert on denied privileged requests."],
        {"flask": r'''from functools import wraps

def require_role(role):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not current_user.is_authenticated or current_user.role != role:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco

@app.route("/admin/users", methods=["POST"])
@require_role("admin")
def create_user():
    ...'''},
        "Call the admin endpoint without credentials and as a normal user; both must return 401 or 403.",
        "medium", "high", ["CWE-285", "OWASP API5:2023"]),

    "CI/CD Pipeline Configuration Exposed": _e(
        "Build pipeline configuration files (.github/workflows, .circleci, .gitlab-ci.yml) are downloadable from the web root.",
        "Reveals build steps, internal hostnames, deployment targets and sometimes embedded secrets.",
        ["Remove pipeline files from the deployed web root.",
         "Block dot-directories and CI config files at the web server.",
         "Rotate any secret that appears in the exposed files."],
        {"nginx": r'''location ~* ^/(\.git|\.github|\.circleci|\.gitlab-ci\.yml|Jenkinsfile) {
    deny all;
}''',
         "apache": r'''<FilesMatch "^(\.gitlab-ci\.yml|Jenkinsfile)$">
    Require all denied
</FilesMatch>
RedirectMatch 404 /\.(git|github|circleci)(/|$)'''},
        "Request the exposed path; it must return 403 or 404.",
        "low", "medium", ["CWE-538", "OWASP A02:2025 Security Misconfiguration"]),

    "CORS misconfiguration": _e(
        "The server reflects arbitrary Origin values or combines a wildcard with credentials.",
        "A malicious site can read authenticated responses from the victim's browser session.",
        ["Use an explicit allowlist of trusted origins; never reflect the Origin header blindly.",
         "Never combine Access-Control-Allow-Origin: * with credentials.",
         "Send Vary: Origin when the response depends on the Origin header."],
        {"flask": r'''ALLOWED = {"https://app.example.com"}

@app.after_request
def cors(resp):
    origin = request.headers.get("Origin")
    if origin in ALLOWED:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Vary"] = "Origin"
    return resp'''},
        "Send a request with Origin: https://evil.example; the response must not echo it.",
        "low", "high", ["CWE-942", "OWASP A02:2025 Security Misconfiguration"]),

    "CRLF Injection": _e(
        "User input containing carriage-return/line-feed characters is placed into HTTP response headers.",
        "Attackers can inject headers or split the response, enabling cache poisoning, session fixation or XSS.",
        ["Strip or reject CR and LF characters in any value used in a header or redirect.",
         "Use the framework header and redirect APIs instead of building raw header strings.",
         "Upgrade the web framework to a version that rejects newlines in headers."],
        {"python": r'''import re

def safe_header_value(value):
    return re.sub(r"[\r\n]+", "", value or "")'''},
        "Send %0d%0aInjected:1 in the vulnerable parameter; no injected header may appear.",
        "low", "high", ["CWE-93", "CWE-113"]),

    "Cache Poisoning": _e(
        "The response depends on request headers that are not part of the cache key (for example X-Forwarded-Host).",
        "An attacker can store a malicious response in a shared cache and serve it to all users.",
        ["Do not build URLs or content from unkeyed headers such as X-Forwarded-Host.",
         "Strip untrusted forwarding headers at the edge and set them from trusted configuration only.",
         "Add every header that influences the response to Vary or the cache key."],
        {"nginx": r'''proxy_set_header X-Forwarded-Host $host;
proxy_cache_key "$scheme$host$request_uri";'''},
        "Send a request with a spoofed X-Forwarded-Host; the response must not reflect it.",
        "medium", "high", ["CWE-444", "PortSwigger Web Cache Poisoning"]),

    "Command Injection (RCE)": _e(
        "User input reaches an operating system command, allowing arbitrary command execution.",
        "Full server compromise: data theft, malware installation, lateral movement.",
        ["Do not call a shell with user input; use library APIs instead.",
         "If a process must run, pass arguments as a list with shell=False and validate against an allowlist.",
         "Run the application as an unprivileged user with minimal permissions."],
        {"python": r'''import subprocess, re

host = request.args["host"]
if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
    abort(400)
out = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=5)'''},
        "Submit ; id and | id in the parameter; no command output may appear.",
        "medium", "critical", ["CWE-78", "OWASP A05:2025 Injection"]),

    "Default Credentials Accepted": _e(
        "A login accepts vendor-default or trivially guessable credentials.",
        "Attackers gain authenticated access with no exploit at all.",
        ["Change every default password during installation and force a change at first login.",
         "Remove or disable unused default accounts.",
         "Enforce password complexity and account lockout."],
        {"shell": r'''passwd username        # change a Linux account password
# Application: delete the default row and require a reset at next login'''},
        "Retry the default credential pair; login must fail.",
        "low", "critical", ["CWE-1392", "CWE-798"]),

    "Default Server Page Exposed": _e(
        "The default web server or framework start page is still served.",
        "Discloses the server product and version and signals an unhardened deployment.",
        ["Remove the default index and sample applications.",
         "Hide version information in server banners."],
        {"apache": r'''ServerTokens Prod
ServerSignature Off''',
         "nginx": r'''server_tokens off;'''},
        "Request / and confirm the default page is gone and the Server header shows no version.",
        "low", "low", ["CWE-200"]),

    "Directory Listing Enabled": _e(
        "The web server lists directory contents when no index file exists.",
        "Exposes backups, source files and internal structure to anyone.",
        ["Disable automatic directory indexes.",
         "Remove files that should not be public from the web root."],
        {"apache": r'''Options -Indexes''', "nginx": r'''autoindex off;'''},
        "Request the directory URL; it must return 403 or 404, not a file list.",
        "low", "medium", ["CWE-548"]),

    "Excessive Data Exposure": _e(
        "API responses return more fields than the client needs, such as internal IDs, hashes or personal data.",
        "Sensitive attributes leak even when the UI hides them.",
        ["Return explicit response schemas (allowlist of fields) instead of whole database rows.",
         "Never serialize password hashes, tokens or internal flags.",
         "Review every endpoint response against what the client actually uses."],
        {"flask": r'''def user_to_public(u):
    return {"id": u.id, "name": u.name}   # allowlist, never u.__dict__

return jsonify(user_to_public(user))'''},
        "Inspect the response; only the allowlisted fields may appear.",
        "medium", "high", ["CWE-213", "OWASP API3:2023"]),

    "GraphQL Introspection Enabled": _e(
        "The GraphQL schema can be fully enumerated through introspection queries.",
        "Gives attackers a complete map of types, queries and mutations, including hidden ones.",
        ["Disable introspection in production.",
         "Add query depth and complexity limits to prevent nested-query denial of service."],
        {"apollo": r'''new ApolloServer({ typeDefs, resolvers, introspection: false })''',
         "graphql-core": r'''from graphql import validate, NoSchemaIntrospectionCustomRule
errors = validate(schema, document, [NoSchemaIntrospectionCustomRule])'''},
        "Send { __schema { types { name } } }; it must be rejected.",
        "low", "medium", ["CWE-200", "OWASP API8:2023"]),

    "HTTP Basic authentication over cleartext": _e(
        "Basic authentication credentials are sent over plain HTTP.",
        "Anyone on the network path can read the username and password (base64 is not encryption).",
        ["Serve the protected area only over HTTPS and redirect HTTP to HTTPS.",
         "Prefer session or token authentication over Basic authentication."],
        {"apache": r'''RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]'''},
        "Request the protected URL over http://; it must redirect to https://.",
        "low", "high", ["CWE-319"]),

    "HTTP Request Smuggling": _e(
        "Front-end and back-end servers parse request length (Content-Length vs Transfer-Encoding) differently.",
        "Attackers can smuggle requests to bypass security controls, poison caches or hijack other users' requests.",
        ["Update the reverse proxy and back-end to current versions.",
         "Reject requests that carry both Content-Length and Transfer-Encoding.",
         "Use HTTP/2 end-to-end or disable back-end connection reuse for untrusted traffic."],
        {"nginx": r'''proxy_http_version 1.1;
proxy_set_header Connection "";
ignore_invalid_headers on;'''},
        "Re-run the smuggling check; ambiguous CL/TE requests must be rejected with 400.",
        "high", "high", ["CWE-444", "PortSwigger HTTP Request Smuggling"]),

    "HTTP TRACE Method Enabled": _e(
        "The TRACE method is enabled and echoes requests back to the client.",
        "Can expose headers such as cookies to scripts (cross-site tracing).",
        ["Disable the TRACE method on the web server."],
        {"apache": r'''TraceEnable off'''},
        "curl -X TRACE <url> must return 405 or 403.",
        "low", "low", ["CWE-16"]),

    "HTTP Verb Tampering": _e(
        "Access controls apply only to some HTTP methods, or an override header changes the effective method.",
        "Attackers bypass authorization by using an unexpected method.",
        ["Apply authorization to every method, not just GET and POST.",
         "Allow only the methods each route needs and reject the rest with 405.",
         "Ignore X-HTTP-Method-Override unless it is explicitly required."],
        {"apache": r'''<LimitExcept GET POST>
    Require all denied
</LimitExcept>''',
         "flask": r'''@app.route("/item", methods=["GET", "POST"])   # explicit allowlist'''},
        "Send PUT, DELETE and an override header to protected routes; they must be rejected.",
        "low", "medium", ["CWE-650"]),

    "HTTP not redirected to HTTPS": _e(
        "The site is reachable over plain HTTP without redirecting to HTTPS.",
        "Traffic and session cookies can be intercepted or modified on the network.",
        ["Redirect all HTTP requests to HTTPS with a 301.",
         "Enable HSTS after confirming HTTPS works everywhere."],
        {"nginx": r'''server {
    listen 80;
    return 301 https://$host$request_uri;
}'''},
        "curl -I http://<host>/ must return 301 with a https:// Location.",
        "low", "medium", ["CWE-319"]),

    "Host Header Injection": _e(
        "The application builds links (for example password-reset URLs) from the untrusted Host header.",
        "Attackers poison reset emails so victims send their reset token to the attacker's domain.",
        ["Build absolute URLs from a configured canonical base URL, never from the Host header.",
         "Validate the Host header against an allowlist of expected hostnames."],
        {"flask": r'''BASE_URL = os.environ["AUTOPWN_BASE_URL"]
reset_link = f"{BASE_URL}/reset?token={token}"

ALLOWED_HOSTS = {"app.example.com"}
if request.host.split(":")[0] not in ALLOWED_HOSTS:
    abort(400)'''},
        "Send a password reset with a spoofed Host header; the link must still use the configured domain.",
        "low", "high", ["CWE-644", "OWASP A07:2025 Authentication Failures"]),

    "Insecure Deserialization": _e(
        "Serialized objects supplied by the client (cookie or form field) are deserialized by the server.",
        "Can lead to remote code execution, privilege escalation or tampering with application state.",
        ["Never deserialize untrusted data with pickle or native object serialization.",
         "Use plain JSON and validate it against a schema.",
         "Sign any client-held state with a server-side secret and verify before use."],
        {"python": r'''import json
from itsdangerous import URLSafeSerializer

s = URLSafeSerializer(SECRET_KEY)
token = s.dumps({"uid": 7})
data = s.loads(token)        # raises BadSignature when tampered'''},
        "Tamper with the serialized value; the server must reject it.",
        "medium", "high", ["CWE-502", "OWASP A08:2025 Software or Data Integrity Failures"]),

    "Insecure Direct Object Reference": _e(
        "Object identifiers can be changed to access records belonging to other users.",
        "Unauthorized reading or modification of other users' data (BOLA).",
        ["Check on the server that the authenticated user owns or may access every requested object.",
         "Filter database queries by the current user, not only by the supplied ID.",
         "Use unguessable identifiers as defence in depth, not as the only control."],
        {"flask": r'''rec = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()'''},
        "Request another user's object ID; the response must be 403 or 404.",
        "medium", "high", ["CWE-639", "OWASP API1:2023"]),

    "JWT Weak Signing Secret (HS256)": _e(
        "The JWT is signed with a weak or guessable HMAC secret that was recovered by dictionary attack.",
        "Attackers can forge valid tokens for any user, including administrators.",
        ["Generate a random secret of at least 256 bits and store it outside the code.",
         "Rotate the secret and invalidate existing tokens.",
         "Consider asymmetric signing (RS256/ES256) for multi-service setups."],
        {"python": r'''import secrets
print(secrets.token_urlsafe(48))   # use as the new signing secret'''},
        "The old weak secret must no longer validate tokens after rotation.",
        "low", "critical", ["CWE-521", "CWE-347"]),

    "JWT alg=none accepted": _e(
        "The server accepts unsigned JWTs that declare alg=none.",
        "Anyone can create tokens with arbitrary claims and impersonate users.",
        ["Verify tokens with an explicit allowlist of algorithms.",
         "Reject any token whose header algorithm is none."],
        {"python": r'''import jwt
claims = jwt.decode(token, KEY, algorithms=["HS256"])   # never omit algorithms'''},
        "Send an alg=none token; the server must return 401.",
        "low", "critical", ["CWE-347"]),

    "LDAP Injection": _e(
        "User input is inserted into LDAP filters without escaping.",
        "Attackers can bypass authentication or extract directory data.",
        ["Escape all user input used in LDAP filters or use parameterized helpers.",
         "Validate input against a strict pattern."],
        {"python": r'''from ldap3.utils.conv import escape_filter_chars
flt = f"(uid={escape_filter_chars(username)})"'''},
        "Submit *)(uid=*))(|(uid=* ; the filter must not change behaviour.",
        "low", "high", ["CWE-90"]),

    "Local File Inclusion (LFI)": _e(
        "A file path parameter lets users read arbitrary files from the server.",
        "Disclosure of source code, configuration and credentials; can escalate to code execution.",
        ["Never pass user input directly into file paths or include statements.",
         "Map user choices to a fixed allowlist of files.",
         "Resolve the real path and confirm it stays inside the intended directory."],
        {"python": r'''import os
BASE = os.path.realpath("/srv/app/pages")
path = os.path.realpath(os.path.join(BASE, name))
if not path.startswith(BASE + os.sep):
    abort(400)''',
         "php.ini": r'''allow_url_include = Off
open_basedir = /var/www/html'''},
        "Request ../../etc/passwd in the parameter; it must be rejected.",
        "low", "high", ["CWE-22", "CWE-98"]),

    "MFA Bypass": _e(
        "The second authentication factor can be skipped or its endpoint reached without completing it.",
        "Stolen passwords are enough to take over accounts despite MFA.",
        ["Track MFA completion in server-side session state and require it for every protected route.",
         "Issue the full session only after the second factor verifies.",
         "Rate-limit and expire one-time codes."],
        {"flask": r'''if not session.get("mfa_verified"):
    abort(403)'''},
        "Access a protected page after the password step only; it must be denied.",
        "medium", "critical", ["CWE-304", "OWASP A07:2025 Authentication Failures"]),

    "Missing Brute-Force Protection": _e(
        "The login endpoint allows unlimited attempts without lockout or throttling.",
        "Passwords can be guessed or stuffed from leaked lists.",
        ["Throttle attempts per account and per IP.",
         "Apply progressive delays or temporary lockout after repeated failures.",
         "Alert on abnormal failure rates."],
        {"flask-limiter": r'''from flask_limiter import Limiter
limiter = Limiter(app=app, key_func=lambda: request.remote_addr)

@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login(): ...'''},
        "Send 20 rapid failed logins; later attempts must return 429 or a lockout.",
        "low", "high", ["CWE-307", "OWASP API2:2023"]),

    "Missing HSTS header": _e(
        "The HTTPS site does not send Strict-Transport-Security.",
        "Browsers can be downgraded to HTTP, enabling interception.",
        ["Send Strict-Transport-Security with a long max-age and includeSubDomains."],
        {"nginx": r'''add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;''',
         "apache": r'''Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"'''},
        "curl -sI https://<host> must show Strict-Transport-Security.",
        "low", "medium", ["CWE-319"]),

    "Weak HSTS policy": _e(
        "The HSTS header is present but its max-age is short or it lacks includeSubDomains.",
        "The protection window is small or subdomains stay downgradable.",
        ["Set max-age to at least 31536000 (one year).",
         "Add includeSubDomains once all subdomains support HTTPS."],
        {"nginx": r'''add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'''},
        "The header must show max-age >= 31536000 and includeSubDomains.",
        "low", "low", ["CWE-319"]),

    "Missing Rate Limiting": _e(
        "Endpoints accept unlimited requests per client.",
        "Enables scraping, brute force and resource exhaustion denial of service.",
        ["Apply per-client rate limits at the proxy and the application.",
         "Return 429 with a Retry-After header when exceeded."],
        {"nginx": r'''limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
location /api/ {
    limit_req zone=api burst=20 nodelay;
}'''},
        "Send 100 rapid requests; later ones must return 429.",
        "low", "medium", ["CWE-770", "OWASP API4:2023"]),

    "Missing Subresource Integrity": _e(
        "Scripts or stylesheets from external hosts load without an integrity hash.",
        "If the external host is compromised, malicious code runs in your pages.",
        ["Add integrity and crossorigin attributes to external script and link tags.",
         "Or self-host the resource."],
        {"html": r'''<script src="https://cdn.example.com/lib.js"
        integrity="sha384-BASE64HASH" crossorigin="anonymous"></script>''',
         "shell": r'''curl -s https://cdn.example.com/lib.js | openssl dgst -sha384 -binary | openssl base64 -A'''},
        "Every external script/link tag must carry an integrity attribute.",
        "low", "low", ["CWE-353"]),

    "Mixed content: passive resource over HTTP": _e(
        "An HTTPS page loads images or media over plain HTTP.",
        "Network attackers can replace or observe those resources and downgrade trust in the page.",
        ["Load every resource over HTTPS.",
         "Add Content-Security-Policy: upgrade-insecure-requests."],
        {"apache": r'''Header always set Content-Security-Policy "upgrade-insecure-requests"'''},
        "The browser console must show no mixed-content warnings.",
        "low", "low", ["CWE-311"]),

    "NoSQL Injection": _e(
        "Query operators ($ne, $gt, $regex) can be injected through user input.",
        "Authentication bypass and unauthorized data access in document databases.",
        ["Validate that user-supplied values are plain strings, numbers or booleans.",
         "Reject keys beginning with $ or containing dots.",
         "Use an ODM with schema validation."],
        {"python": r'''user = request.json.get("user")
if not isinstance(user, str):
    abort(400)'''},
        'Send {"$ne": null} in a field; it must be rejected.',
        "low", "high", ["CWE-943"]),

    "OAuth Misconfiguration": _e(
        "OAuth flows accept arbitrary redirect_uri values or omit the state parameter.",
        "Attackers can steal authorization codes or perform login CSRF.",
        ["Match redirect_uri exactly against pre-registered values.",
         "Generate and verify an unguessable state value per request.",
         "Use PKCE for public clients."],
        {"python": r'''import secrets
state = secrets.token_urlsafe(24)
session["oauth_state"] = state
# On callback: compare request.args["state"] with session["oauth_state"]'''},
        "Alter redirect_uri and drop state; the authorization server must refuse.",
        "medium", "high", ["CWE-601", "RFC 6819"]),

    "Open Redirect": _e(
        "A redirect parameter accepts arbitrary external URLs.",
        "Used in phishing and to bypass URL allowlists in other flows.",
        ["Redirect only to relative paths or an allowlist of hosts.",
         "Reject values containing // or a different scheme or host."],
        {"flask": r'''from urllib.parse import urlparse

def safe_next(url):
    p = urlparse(url or "")
    if p.netloc or p.scheme or not (url or "").startswith("/") or (url or "").startswith("//"):
        return "/"
    return url'''},
        "Use ?next=https://evil.example; the response must not redirect off-site.",
        "low", "medium", ["CWE-601"]),

    "Password Reset Token Weakness": _e(
        "Reset tokens are predictable, long-lived or reusable.",
        "Attackers can take over accounts by guessing or replaying tokens.",
        ["Generate tokens with a cryptographically secure generator (at least 128 bits).",
         "Store only a hash of the token, expire it within 15-60 minutes and make it single-use.",
         "Invalidate all outstanding tokens after a successful reset."],
        {"python": r'''import secrets, hashlib
token = secrets.token_urlsafe(32)
stored = hashlib.sha256(token.encode()).hexdigest()   # store this, email the token'''},
        "Reuse a token and use an expired one; both must fail.",
        "low", "high", ["CWE-640", "CWE-330"]),

    "Password form served over HTTP": _e(
        "A page containing a password field is delivered over plain HTTP.",
        "Credentials can be captured or the form replaced by a network attacker.",
        ["Serve all pages with credential forms over HTTPS only.",
         "Redirect HTTP to HTTPS and enable HSTS."],
        {"nginx": r'''server { listen 80; return 301 https://$host$request_uri; }'''},
        "Open the login page via http://; it must redirect to https://.",
        "low", "high", ["CWE-319"]),

    "Permissive Cross-Domain Policy": _e(
        "crossdomain.xml or clientaccesspolicy.xml grants access to all domains.",
        "Other sites can make authenticated cross-domain requests through legacy plugins.",
        ["Remove the policy file if no plugin needs it.",
         "Otherwise list only specific trusted domains."],
        {"xml": r'''<cross-domain-policy>
  <allow-access-from domain="trusted.example.com" secure="true"/>
</cross-domain-policy>'''},
        "The policy must not contain domain=\"*\".",
        "low", "medium", ["CWE-942"]),

    "Potential DOM XSS Sink": _e(
        "Client-side code writes untrusted data into dangerous sinks such as innerHTML, document.write or eval.",
        "Attackers can run script in the victim's browser through crafted URLs.",
        ["Use textContent instead of innerHTML for untrusted data.",
         "Avoid eval, document.write and string-based setTimeout.",
         "Enable Trusted Types or a strict Content-Security-Policy."],
        {"javascript": r'''el.textContent = userValue;   // instead of el.innerHTML = userValue'''},
        "Pass <img src=x onerror=alert(1)> through the source; it must render as text.",
        "medium", "medium", ["CWE-79", "OWASP DOM XSS Prevention Cheat Sheet"]),

    "Private key exposed": _e(
        "A private key file is downloadable from the web server.",
        "Attackers can impersonate the server, decrypt captured traffic or authenticate as the key owner.",
        ["Remove the key from the web root immediately.",
         "Treat the key as compromised: revoke the certificate and generate a new key pair.",
         "Block key and certificate file extensions at the web server."],
        {"nginx": r'''location ~* \.(pem|key|p12|pfx)$ { deny all; }'''},
        "Request the key URL; it must return 403 or 404, and the old certificate must be revoked.",
        "medium", "critical", ["CWE-321", "CWE-538"]),

    "Prototype Pollution": _e(
        "User-controlled keys such as __proto__ or constructor.prototype are merged into JavaScript objects.",
        "Can alter application logic globally, leading to privilege escalation or remote code execution.",
        ["Reject __proto__, constructor and prototype keys when merging user input.",
         "Use Object.create(null) or Map for dictionaries of untrusted keys.",
         "Update vulnerable merge/clone libraries."],
        {"javascript": r'''const BAD = new Set(["__proto__", "constructor", "prototype"]);
function safeMerge(target, src) {
  for (const k of Object.keys(src)) {
    if (BAD.has(k)) continue;
    target[k] = src[k];
  }
  return target;
}'''},
        'Send {"__proto__": {"x": 1}}; ({}).x must stay undefined.',
        "medium", "high", ["CWE-1321"]),

    "Race Condition": _e(
        "Check-then-act logic can be exploited by parallel requests (for example redeeming a coupon twice).",
        "Balance, coupon or inventory abuse and inconsistent state.",
        ["Perform the check and update as one atomic database operation.",
         "Use transactions with row locks or unique constraints.",
         "Use idempotency keys for sensitive operations."],
        {"sql": r'''UPDATE coupons SET used = 1 WHERE id = ? AND used = 0;
-- succeed only when rowcount == 1'''},
        "Send 20 parallel redemptions; exactly one may succeed.",
        "medium", "high", ["CWE-362"]),

    "Reflected XSS": _e(
        "User input is reflected in the page without output encoding.",
        "Attackers run script in victims' sessions, stealing data or performing actions.",
        ["Encode output for its context (HTML, attribute, JavaScript, URL).",
         "Use a templating engine with autoescape enabled.",
         "Add a Content-Security-Policy and mark session cookies HttpOnly."],
        {"flask": r'''# Jinja2 autoescape is on for .html templates; never use |safe on user data
resp.headers["Content-Security-Policy"] = "default-src 'self'"'''},
        "Submit <script>alert(1)</script>; it must be displayed as text.",
        "low", "high", ["CWE-79", "OWASP A05:2025 Injection"]),

    "SQL Injection": _e(
        "User input is concatenated into SQL statements.",
        "Attackers can read, modify or delete the database and sometimes execute commands.",
        ["Use parameterized queries or prepared statements everywhere.",
         "Never build SQL with string formatting.",
         "Run the database account with least privilege and hide SQL errors from users."],
        {"python": r'''cur.execute("SELECT * FROM users WHERE name = %s", (name,))   # psycopg2
cur.execute("SELECT * FROM users WHERE name = ?", (name,))     # sqlite3'''},
        "Submit ' OR '1'='1 and a time-delay payload; behaviour must not change.",
        "medium", "critical", ["CWE-89", "OWASP A05:2025 Injection"]),

    "SSTI (Server-Side Template Injection)": _e(
        "User input is evaluated as part of a server-side template.",
        "Often escalates to remote code execution.",
        ["Never build template source from user input; pass it only as variables.",
         "Use a sandboxed environment when users must author templates."],
        {"python": r'''from flask import render_template
return render_template("page.html", name=user_input)      # variable, not template text
# Never: render_template_string("Hello " + user_input)'''},
        "Submit {{7*7}}; the output must show it literally, not 49.",
        "low", "critical", ["CWE-1336", "OWASP A05:2025 Injection"]),

    "Server-Side Request Forgery": _e(
        "The server fetches attacker-supplied URLs, reaching internal services or cloud metadata.",
        "Internal network scanning, cloud credential theft (169.254.169.254), access to internal admin tools.",
        ["Allowlist permitted destination hosts instead of filtering bad ones.",
         "Resolve the hostname, then block private, loopback and link-local addresses.",
         "Disable redirects on server-side fetches and enforce IMDSv2 on cloud instances."],
        {"python": r'''import ipaddress, socket
from urllib.parse import urlparse

def is_safe(url):
    host = urlparse(url).hostname
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)'''},
        "Request http://169.254.169.254/ through the feature; it must be refused.",
        "medium", "high", ["CWE-918", "OWASP A01:2025 Broken Access Control"]),

    "Session Fixation": _e(
        "The session identifier is not renewed when a user logs in.",
        "An attacker who sets a known session ID before login can hijack the authenticated session.",
        ["Generate a new session ID on login and on privilege change.",
         "Invalidate the old session server-side."],
        {"flask": r'''session.clear()          # drop any pre-login session data
login_user(user)         # new session identifier is issued'''},
        "Compare the session cookie before and after login; it must change.",
        "low", "medium", ["CWE-384"]),

    "Subdomain Takeover Candidate": _e(
        "A DNS record points to an external service that no longer exists or is unclaimed.",
        "Attackers can claim the resource and serve content on your domain.",
        ["Delete DNS records that point to decommissioned services.",
         "Verify ownership of every third-party endpoint referenced in DNS.",
         "Audit DNS regularly for dangling CNAME records."],
        {"shell": r'''dig +short CNAME sub.example.com
curl -sI https://sub.example.com'''},
        "The record must be removed or the target service must be claimed and serve your content.",
        "low", "high", ["CWE-1327", "CWE-350"]),

    "TLS certificate expires soon": _e(
        "The TLS certificate will expire shortly.",
        "Browsers will show security errors and clients may stop connecting.",
        ["Renew the certificate now and automate renewal."],
        {"shell": r'''certbot renew --dry-run
echo | openssl s_client -connect HOST:443 2>/dev/null | openssl x509 -noout -enddate'''},
        "The certificate expiry date must be more than 30 days away.",
        "low", "medium", ["CWE-298"]),

    "Typosquatted Dependency Name": _e(
        "A declared dependency has a name very close to a popular package.",
        "It may be a malicious look-alike that runs attacker code during installation or at runtime.",
        ["Verify the package name, publisher and download history before use.",
         "Replace it with the intended package and pin versions with hashes.",
         "Run installs in a locked-down environment and review install scripts."],
        {"shell": r'''pip install --require-hashes -r requirements.txt'''},
        "Every dependency must resolve to the intended, verified package.",
        "low", "high", ["CWE-1357", "OWASP A03:2025 Software Supply Chain Failures"]),

    "Unhandled Exception Handling": _e(
        "Malformed input crashes the request, hangs the server or exposes error details.",
        "Denial of service and disclosure of stack traces and internal paths.",
        ["Validate input types, sizes and encodings at the boundary.",
         "Add global error handlers that return generic messages and log details server-side.",
         "Set request size limits and timeouts."],
        {"flask": r'''app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

@app.errorhandler(Exception)
def handle_error(e):
    app.logger.exception(e)
    return {"error": "internal error"}, 500'''},
        "Send malformed and oversized input; responses must be clean 4xx/5xx without stack traces.",
        "medium", "medium", ["CWE-755", "OWASP A10:2025 Mishandling of Exceptional Conditions"]),

    "Unsigned Client-Side Privilege Data (cookie)": _e(
        "Privilege or role information is stored in a cookie that is not signed or verified.",
        "Users can edit the cookie to gain administrative rights.",
        ["Keep roles and privileges on the server and look them up per request.",
         "If client-held state is needed, sign it and verify the signature."],
        {"flask": r'''# Use the signed Flask session; the role is read from the database each request
role = User.query.get(session["uid"]).role'''},
        "Edit the role cookie; privileges must not change.",
        "low", "high", ["CWE-565", "CWE-639"]),

    "User Enumeration": _e(
        "Login or reset responses reveal whether an account exists through different messages, codes or lengths.",
        "Attackers build lists of valid accounts for targeted password attacks.",
        ["Return the same message, status code and response size for existing and non-existing accounts.",
         "Equalize timing by always performing a password hash comparison."],
        {"flask": r'''return {"error": "Invalid username or password"}, 401   # identical in every failure path'''},
        "Compare responses for valid and invalid usernames; they must be identical.",
        "low", "medium", ["CWE-204"]),

    "Weak Password Hashing": _e(
        "Passwords are hashed with a fast or unsalted algorithm such as MD5 or SHA-1.",
        "Leaked hashes can be cracked quickly.",
        ["Use Argon2id or bcrypt with per-password salts.",
         "Re-hash existing passwords on next successful login."],
        {"python": r'''from argon2 import PasswordHasher
ph = PasswordHasher()
h = ph.hash(password)
ph.verify(h, password)'''},
        "Stored hashes must use the new algorithm prefix (argon2id or bcrypt).",
        "medium", "high", ["CWE-916", "OWASP A04:2025 Cryptographic Failures"]),

    "Weak password hash exposed": _e(
        "A weak password hash was disclosed to unauthenticated users.",
        "Offline cracking turns the leak into working credentials.",
        ["Remove the exposure and find out how the hash was leaked.",
         "Force password resets for affected accounts.",
         "Migrate to Argon2id or bcrypt."],
        {"python": r'''from argon2 import PasswordHasher
PasswordHasher().hash(new_password)'''},
        "The hash must no longer appear in any response and affected accounts must have rotated passwords.",
        "medium", "high", ["CWE-916", "CWE-200"]),

    "Weak TLS Configuration": _e(
        "The server negotiates weak ciphers or uses a small key.",
        "Traffic may be decrypted or downgraded by attackers.",
        ["Allow only TLS 1.2 and TLS 1.3.",
         "Disable weak ciphers (RC4, 3DES, export, NULL).",
         "Use RSA keys of at least 2048 bits or ECDSA P-256."],
        {"nginx": r'''ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4;
ssl_prefer_server_ciphers on;''',
         "apache": r'''SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4'''},
        "Scan with nmap --script ssl-enum-ciphers; no weak cipher may remain.",
        "low", "high", ["CWE-326", "CWE-327"]),

    "XPath Injection": _e(
        "User input is concatenated into XPath expressions.",
        "Attackers can bypass authentication or read XML data they should not access.",
        ["Use parameterized XPath variables.",
         "Validate input against a strict pattern."],
        {"python": r'''from lxml import etree
res = tree.xpath("//user[name=$n and pass=$p]", n=username, p=password)'''},
        "Submit ' or '1'='1; the query result must not change.",
        "low", "high", ["CWE-643"]),

    "XXE": _e(
        "The XML parser resolves external entities or DOCTYPE declarations in untrusted XML.",
        "File disclosure, internal network access (SSRF) and denial of service.",
        ["Disable DTD processing and external entity resolution in the XML parser.",
         "Use defusedxml or equivalent hardened parsers."],
        {"python": r'''import defusedxml.ElementTree as ET
root = ET.fromstring(xml_bytes)''',
         "lxml": r'''parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)'''},
        "Submit XML with an external entity; it must be rejected or ignored.",
        "low", "high", ["CWE-611", "OWASP A02:2025 Security Misconfiguration"]),
}


EXTRA_ENTRIES["Missing security header"] = _e(
    "One or more recommended HTTP security response headers are not sent (for example Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or Strict-Transport-Security).",
    "Browsers lose built-in protections against script injection, clickjacking, MIME sniffing and information leakage.",
    ["Send the missing headers globally from the web server so every response carries them.",
     "Introduce Content-Security-Policy in report-only mode first, then enforce it once violations are resolved.",
     "Send Strict-Transport-Security only on HTTPS responses."],
    {"nginx": r'''add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;
add_header Content-Security-Policy "default-src 'self'" always;''',
     "apache": r'''Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
Header always set Content-Security-Policy "default-src 'self'"'''},
    "curl -sI <url> must list every header; re-run the header check.",
    "low", "medium", ["CWE-693", "OWASP A02:2025 Security Misconfiguration"])


from remediation_kb_ext2 import apply as _apply_m9a  # m9a
_apply_m9a(EXTRA_ENTRIES, ALIASES, _e)
from remediation_kb_ext3 import apply as _apply_m9b  # m9b
_apply_m9b(EXTRA_ENTRIES, ALIASES, _e)
from remediation_kb_ext4 import apply as _apply_m9t  # m9t
_apply_m9t(EXTRA_ENTRIES, ALIASES, _e)
from remediation_kb_ext5 import apply as _apply_m9u  # m9u
_apply_m9u(EXTRA_ENTRIES, ALIASES, _e)
