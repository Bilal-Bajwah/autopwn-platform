"""Settings, API key handling and enable checks for the AI-assisted SOC."""

import os
import re
import sqlite3

import ai_audit

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
PROVIDERS = ("mock", "claude", "ollama")
MODES = ("advisory", "approval")
DEFAULT_MODEL = "claude-sonnet-5-5"

_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?$")


def _bool(value):
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return "1"
    if text in ("0", "false", "no", "off"):
        return "0"
    raise ValueError("expected a boolean")


def _choice(options):
    def check(value):
        text = str(value).strip().lower()
        if text not in options:
            raise ValueError("must be one of: " + ", ".join(options))
        return text
    return check


def _number(low, high, integer=False):
    def check(value):
        try:
            number = int(str(value).strip()) if integer else float(str(value).strip())
        except ValueError:
            raise ValueError("expected a number")
        if number != number or number < low or number > high:
            raise ValueError("must be between %s and %s" % (low, high))
        return str(number)
    return check


def _model(value):
    text = str(value).strip()
    if not _MODEL_RE.match(text):
        raise ValueError("invalid model name")
    return text


def _url(value):
    text = str(value).strip().rstrip("/")
    if not _URL_RE.match(text):
        raise ValueError("expected an http(s) URL such as http://127.0.0.1:11434")
    return text


def _roles(value):
    items = [p.strip().lower() for p in str(value).split(",") if p.strip()]
    if not items or len(items) > 10 or any(
            not re.match(r"^[a-z][a-z0-9_]{1,30}$", p) for p in items):
        raise ValueError("expected a comma-separated list of role names")
    return ",".join(dict.fromkeys(items))


# key: (default, validator)
SETTINGS = {
    "enabled": ("0", _bool),
    "mode": ("approval", _choice(MODES)),
    "provider": ("mock", _choice(PROVIDERS)),
    "model": (DEFAULT_MODEL, _model),
    "ollama_url": ("http://127.0.0.1:11434", _url),
    "ollama_model": ("llama3.1", _model),
    "daily_budget_usd": ("6.0", _number(0, 1000)),
    "max_input_tokens": ("3500", _number(500, 50000, True)),
    "max_output_tokens": ("900", _number(100, 8000, True)),
    "min_severity": ("medium", _choice(tuple(SEVERITY_ORDER))),
    "timeout_seconds": ("30", _number(5, 120, True)),
    "dedupe_hours": ("6", _number(0, 168, True)),
    "max_calls_per_hour": ("60", _number(1, 10000, True)),
    "price_input_per_mtok": ("2.0", _number(0, 1000)),
    "price_output_per_mtok": ("10.0", _number(0, 1000)),
    "approval_ttl_hours": ("24", _number(1, 168, True)),
    "approver_roles": ("admin,senior_defensive", _roles),
    "ip_block_hours": ("24", _number(1, 720, True)),
}


def get(conn, key):
    if key not in SETTINGS:
        raise ValueError("unknown AI setting: %s" % key)
    row = conn.execute("SELECT value FROM ai_settings WHERE key = ?", (key,)).fetchone()
    return row[0] if row else SETTINGS[key][0]


def get_float(conn, key):
    return float(get(conn, key))


def get_int(conn, key):
    return int(float(get(conn, key)))


def get_all(conn):
    values = {key: spec[0] for key, spec in SETTINGS.items()}
    for row in conn.execute("SELECT key, value FROM ai_settings"):
        if row[0] in values:
            values[row[0]] = row[1]
    return values


def set_value(conn, key, value, updated_by="system"):
    """Validate and store one setting; returns the normalised value."""
    if key not in SETTINGS:
        raise ValueError("unknown AI setting: %s" % key)
    try:
        clean = SETTINGS[key][1](value)
    except ValueError as exc:
        raise ValueError("%s: %s" % (key, exc))
    conn.execute(
        "INSERT INTO ai_settings (key, value, updated_by, updated_at) "
        "VALUES (?, ?, ?, CURRENT_TIMESTAMP) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
        "updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
        (key, clean, str(updated_by)[:100]),
    )
    conn.commit()
    ai_audit.record(conn, "setting_changed", updated_by, {"key": key, "value": clean})
    return clean


def kill_switch_active(conn):
    """True when the platform-wide kill switch is on (table may not exist)."""
    try:
        row = conn.execute(
            "SELECT kill_switch_active FROM platform_settings WHERE id = 1"
        ).fetchone()
    except sqlite3.Error as exc:
        # A missing table means the switch was never set up (off). Any other
        # read error counts as on, so risky AI actions fail safe.
        return "no such table" not in str(exc).lower()
    return bool(row and row[0])


def is_enabled(conn):
    """AI analysis runs only when switched on and the kill switch is off."""
    return get(conn, "enabled") == "1" and not kill_switch_active(conn)


def severity_meets_threshold(conn, severity):
    level = SEVERITY_ORDER.get(str(severity).strip().lower(), 0)
    return level >= SEVERITY_ORDER[get(conn, "min_severity")]


def get_api_key():
    """API key comes from the environment only, never from the database."""
    key = os.environ.get("AUTOPWN_ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
    return (key or "").strip()


def masked_key():
    key = get_api_key()
    if not key:
        return "not set"
    return "set (ends with %s)" % key[-4:]
