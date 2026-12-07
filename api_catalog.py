"""api_catalog.py - builds the API endpoint catalogue served at /api/docs from the live Flask routing table."""

HIDDEN_METHODS = {"HEAD", "OPTIONS"}

GROUPS = (
    (("/api/login/2fa", "/api/admin/2fa"), "Two-factor authentication"),
    (("/api/soc",), "SOC"),
    (("/api/ai",), "AI-assisted SOC"),
    (("/api/admin",), "Administration"),
    (("/api/targets", "/api/whitelist", "/api/authorize"), "Targets and authorization"),
    (("/api/remediat",), "Remediation"),
    (("/api/login", "/api/logout", "/api/me", "/api/forgot-password", "/api/reset-password",
      "/api/change-password", "/api/verify-email"), "Authentication"),
    (("/api/scan", "/api/pipeline", "/api/v1/scans", "/api/v1/dashboard"), "Scans and pipeline"),
    (("/api/risk", "/api/attack-path", "/api/report"), "Risk and reports"),
)


def group_for(path):
    for prefixes, name in GROUPS:
        if path.startswith(prefixes):
            return name
    return "General"


def build_api_catalog(flask_app):
    """Returns {group: [{"path": ..., "methods": [...]}]} for every /api route."""
    groups = {}
    for rule in flask_app.url_map.iter_rules():
        if rule.endpoint == "static" or not rule.rule.startswith("/api/"):
            continue
        methods = sorted(m for m in rule.methods if m not in HIDDEN_METHODS)
        groups.setdefault(group_for(rule.rule), []).append({"path": rule.rule, "methods": methods})
    for items in groups.values():
        items.sort(key=lambda item: (item["path"], item["methods"]))
    return {name: groups[name] for name in sorted(groups)}
