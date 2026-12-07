"""Error-handling knowledge base (Module 8, Group 3).

Signatures of verbose error pages, framework debug pages and exposed
debug / diagnostic endpoints, used by the exceptional-condition checks in
webvuln_scan.py. Every signature is a structural pattern (stack-trace
frames, framework banners, file-path-bearing warnings) rather than a
loose keyword, so ordinary pages are not reported. Findings carry only a
short excerpt, never the full response.
"""

import re

# kind "debug": the framework itself is running in debug mode.
# kind "leak":  an error message exposes internals (code, paths, queries).
# plain=True:   match against the response with HTML tags stripped.
ERROR_SIGNATURES = [
    {"key": "werkzeug", "label": "Werkzeug / Flask debugger", "kind": "debug",
     "severity": "high", "plain": False,
     "re": r"Werkzeug Debugger|The debugger caught an exception in your WSGI application"},
    {"key": "django", "label": "Django debug page", "kind": "debug",
     "severity": "high", "plain": False,
     "re": r"You're seeing this error because you have\s+(?:<code>)?DEBUG\s*=\s*True|Using the URLconf defined in"},
    {"key": "rails", "label": "Rails development error page", "kind": "debug",
     "severity": "high", "plain": False,
     "re": r"Action Controller: Exception caught|ActionController::RoutingError"},
    {"key": "laravel", "label": "Laravel debug page", "kind": "debug",
     "severity": "high", "plain": False,
     "re": r"Whoops\\Exception|facade/ignition|spatie/laravel-ignition"},
    {"key": "aspnet", "label": "ASP.NET detailed error", "kind": "leak",
     "severity": "medium", "plain": False,
     "re": r"Server Error in '[^']*' Application|\bat System\.[\w.]+\("},
    {"key": "java", "label": "Java stack trace", "kind": "leak",
     "severity": "medium", "plain": False,
     "re": r"\bat\s+[\w.$]+\([\w$]+\.java:\d+\)"},
    {"key": "aspnet", "label": "ASP.NET error page", "kind": "debug",
     "severity": "high", "plain": False,
     "re": r"Server Error in '/' Application"},
    {"key": "python", "label": "Python traceback", "kind": "leak",
     "severity": "medium", "plain": False,
     "re": r"Traceback \(most recent call last\)"},
    {"key": "php", "label": "PHP error with file path", "kind": "leak",
     "severity": "medium", "plain": True,
     "re": r"(?:Fatal error|Warning|Notice|Parse error|Deprecated)\s*:[^\n]{0,300}?\sin\s+(?:/|[A-Za-z]:\\)\S+\s+on\s+line\s+\d+|Stack trace:\s*#0"},
    {"key": "node", "label": "Node.js stack trace", "kind": "leak",
     "severity": "medium", "plain": False,
     "re": r"\bat\s+(?:[\w.$<>]+\s+)?\((?:/|[A-Za-z]:\\)[^)\n]*\.(?:js|ts|mjs):\d+:\d+\)"},
    {"key": "go", "label": "Go panic trace", "kind": "leak",
     "severity": "medium", "plain": False,
     "re": r"goroutine \d+ \[running\]|^panic: "},
    {"key": "sql", "label": "Database error message", "kind": "leak",
     "severity": "medium", "plain": False,
     "re": r"You have an error in your SQL syntax|\bORA-\d{5}\b|SQLSTATE\[\w+\]|Unclosed quotation mark after the character string|sqlite3?\.OperationalError|PostgreSQL.{0,40}ERROR:|mysqli?_\w+\(\)\s*:"},
]

PATH_SIGNATURE = {
    "key": "path", "label": "Server file path", "kind": "leak", "severity": "low",
    "re": r"(?:/var/www|/home/[\w.-]+|/usr/(?:local/)?(?:lib|share)/[\w.-]+|/opt/[\w.-]+|[A-Za-z]:\\(?:inetpub|Users|Windows|xampp)\\)[^\s'\"<>]{2,}",
}


def _excerpt(match):
    """Shorten a regex match to one clean line of at most 120 characters."""
    return re.sub(r"\s+", " ", match.group(0)).strip()[:120]


def analyze_response(status, text):
    """Return a list of hits (key, label, kind, severity, excerpt) for one response."""
    body = (text or "")[:200000]
    plain = re.sub(r"<[^>]+>", " ", body)
    hits = []
    for sig in ERROR_SIGNATURES:
        subject = plain if sig["plain"] else body
        m = re.search(sig["re"], subject, re.MULTILINE)
        if m:
            hits.append({"key": sig["key"], "label": sig["label"], "kind": sig["kind"],
                         "severity": sig["severity"], "excerpt": _excerpt(m)})
    if not hits and status >= 400:
        m = re.search(PATH_SIGNATURE["re"], plain)
        if m:
            hits.append({"key": PATH_SIGNATURE["key"], "label": PATH_SIGNATURE["label"],
                         "kind": "leak", "severity": PATH_SIGNATURE["severity"],
                         "excerpt": _excerpt(m)})
    return hits


# ------------------------------------------------------------------
# Exposed debug / diagnostic endpoints
# ------------------------------------------------------------------
DEBUG_ENDPOINTS = [
    {"path": "console", "label": "Werkzeug console", "severity": "high",
     "needs": [r"Werkzeug Debugger"],
     "why": "The interactive Werkzeug console is reachable; with debug mode on, an attacker who gets past the PIN can run Python code on the server"},
    {"path": "_ignition/health-check", "label": "Laravel Ignition", "severity": "high",
     "needs": [r"can_execute_commands"],
     "why": "Laravel Ignition is exposed; older versions allow remote code execution (CVE-2021-3129)"},
    {"path": "telescope", "label": "Laravel Telescope", "severity": "high",
     "needs": [r"Laravel Telescope"],
     "why": "The Telescope dashboard exposes requests, queries, exceptions and logs"},
    {"path": "_profiler/", "label": "Symfony profiler", "severity": "high",
     "needs": [r"Symfony Profiler"],
     "why": "The Symfony profiler exposes request data, configuration and logs"},
    {"path": "rails/info/properties", "label": "Rails info page", "severity": "high",
     "needs": [r"Rails version", r"Ruby version"],
     "why": "The Rails development info page discloses framework and environment details"},
    {"path": "actuator", "label": "Spring Boot actuator index", "severity": "medium",
     "needs": [r'"_links"', r'"self"', r'"href"'],
     "why": "The actuator index lists the management endpoints that are enabled"},
    {"path": "actuator/env", "label": "Spring Boot /actuator/env", "severity": "high",
     "needs": [r'"propertySources"|"activeProfiles"'],
     "why": "The environment endpoint exposes configuration properties and can leak secrets"},
    {"path": "actuator/configprops", "label": "Spring Boot /actuator/configprops", "severity": "medium",
     "needs": [r'"contexts"', r'"beans"'],
     "why": "The configprops endpoint exposes the application configuration"},
    {"path": "actuator/mappings", "label": "Spring Boot /actuator/mappings", "severity": "medium",
     "needs": [r'"contexts"', r'"dispatcherServlets"|"handler"'],
     "why": "The mappings endpoint lists every route of the application"},
    {"path": "actuator/heapdump", "label": "Spring Boot /actuator/heapdump", "severity": "critical",
     "stream": True, "magic": b"JAVA PROFILE",
     "why": "A JVM heap dump is downloadable and normally contains credentials, tokens and session data"},
    {"path": "server-status", "label": "Apache mod_status", "severity": "medium",
     "needs": [r"Apache Server Status for"],
     "why": "The status page exposes server load, client addresses and requested URLs"},
    {"path": "server-info", "label": "Apache mod_info", "severity": "medium",
     "needs": [r"Apache Server Information"],
     "why": "The info page exposes the server configuration and loaded modules"},
    {"path": "nginx_status", "label": "nginx stub_status", "severity": "low",
     "needs": [r"Active connections:\s*\d+"],
     "why": "The status page exposes connection statistics"},
    {"path": "phpinfo.php", "label": "phpinfo()", "severity": "medium",
     "needs": [r"PHP Version", r"Zend Engine|phpinfo\(\)"],
     "why": "phpinfo() exposes the PHP configuration, loaded modules, paths and environment variables"},
    {"path": "info.php", "label": "phpinfo()", "severity": "medium",
     "needs": [r"PHP Version", r"Zend Engine|phpinfo\(\)"],
     "why": "phpinfo() exposes the PHP configuration, loaded modules, paths and environment variables"},
    {"path": "test.php", "label": "phpinfo()", "severity": "medium",
     "needs": [r"PHP Version", r"Zend Engine|phpinfo\(\)"],
     "why": "phpinfo() exposes the PHP configuration, loaded modules, paths and environment variables"},
    {"path": "elmah.axd", "label": "ELMAH error log", "severity": "high",
     "needs": [r"Error Log for"],
     "why": "The ELMAH log exposes stack traces, request data and session cookies"},
    {"path": "trace.axd", "label": "ASP.NET trace viewer", "severity": "high",
     "needs": [r"Application Trace"],
     "why": "The trace viewer exposes recent requests, headers and session data"},
    {"path": "debug/pprof/", "label": "Go pprof", "severity": "high",
     "needs": [r"Types of profiles available"],
     "why": "The profiler exposes runtime internals and allows costly profiling requests"},
    {"path": "debug/vars", "label": "Go expvar", "severity": "medium",
     "needs": [r'"cmdline"', r'"memstats"'],
     "why": "The expvar endpoint exposes the process command line and memory statistics"},
    {"path": "jmx-console/", "label": "JBoss JMX console", "severity": "critical",
     "needs": [r"JMX Console|JMX Agent View"],
     "why": "The JMX console allows management and deployment operations on the application server"},
]


def debug_endpoint_matches(entry, text):
    """True if every signature pattern of `entry` occurs in the response text."""
    return all(re.search(p, text or "", re.IGNORECASE | re.DOTALL) for p in entry["needs"])
