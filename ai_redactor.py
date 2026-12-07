"""Redaction of secrets and personal data before text leaves the platform."""

import re

MAX_INPUT_CHARS = 100000
MAX_DEPTH = 6
PLACEHOLDER = "[REDACTED:%s]"

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.S,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_TOKENS = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})"
)
_AUTH = re.compile(
    r"\b(authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|digest|token)?"
    r"\s*[^\s,;\"']+",
    re.I,
)
_COOKIE = re.compile(r"\b(cookie|set-cookie)\s*:\s*[^\r\n]+", re.I)
_SECRET_NAMES = (
    r"password|passwd|pwd|passphrase|secret|client_secret|token|access_token"
    r"|refresh_token|api[_-]?key|apikey|session(?:_?id)?|sessid|phpsessid"
    r"|csrf(?:_?token)?|private_key"
)
_KV = re.compile(
    r"\b(" + _SECRET_NAMES + r")\b(\s*[\"']?\s*[:=]\s*[\"']?)([^\s\"'&,;}\]]+)",
    re.I,
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_CNIC = re.compile(r"\b\d{5}-\d{7}-\d\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_BLOB = re.compile(r"(?<![A-Za-z0-9_=-])[A-Za-z0-9_=-]{40,}(?![A-Za-z0-9_=-])")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_SENSITIVE_KEY = re.compile(
    r"password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|session"
    r"|csrf|private[_-]?key",
    re.I,
)


def _luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _merge(target, source):
    for key, value in source.items():
        target[key] = target.get(key, 0) + value


def redact_text(text):
    """Return (clean_text, counts). Counts maps rule label to hits."""
    counts = {}
    if text is None:
        return "", counts
    text = _CTRL.sub(" ", str(text)[:MAX_INPUT_CHARS])

    def bump(label):
        counts[label] = counts.get(label, 0) + 1

    def fixed(pattern, label, value):
        def repl(match):
            bump(label)
            return PLACEHOLDER % label
        return pattern.sub(repl, value)

    text = fixed(_PRIVATE_KEY, "private_key", text)
    text = fixed(_JWT, "jwt", text)
    text = fixed(_TOKENS, "token", text)

    def auth_repl(match):
        bump("auth")
        return match.group(1) + ": " + PLACEHOLDER % "auth"
    text = _AUTH.sub(auth_repl, text)

    def cookie_repl(match):
        bump("cookie")
        return match.group(1) + ": " + PLACEHOLDER % "cookie"
    text = _COOKIE.sub(cookie_repl, text)

    def kv_repl(match):
        if match.group(3).startswith("[REDACTED"):
            return match.group(0)
        bump("secret")
        return match.group(1) + match.group(2) + PLACEHOLDER % "secret"
    text = _KV.sub(kv_repl, text)

    text = fixed(_EMAIL, "email", text)

    def card_repl(match):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            bump("card")
            return PLACEHOLDER % "card"
        return match.group(0)
    text = _CARD.sub(card_repl, text)

    text = fixed(_CNIC, "national_id", text)
    text = fixed(_SSN, "national_id", text)

    def blob_repl(match):
        value = match.group(0)
        if _HEX.match(value):
            return value
        if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            return value
        bump("blob")
        return PLACEHOLDER % "blob"
    text = _BLOB.sub(blob_repl, text)
    return text, counts


def redact_obj(obj, _counts=None, _depth=0):
    """Redact every string inside a nested structure. Returns (clean, counts)."""
    counts = _counts if _counts is not None else {}
    if _depth > MAX_DEPTH:
        return PLACEHOLDER % "too_deep", counts
    if isinstance(obj, str):
        clean, found = redact_text(obj)
        _merge(counts, found)
        return clean, counts
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            name = str(key)[:100]
            if _SENSITIVE_KEY.search(name) and not isinstance(value, (dict, list, tuple)):
                _merge(counts, {"secret": 1})
                out[name] = PLACEHOLDER % "secret"
            else:
                out[name] = redact_obj(value, counts, _depth + 1)[0]
        return out, counts
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, counts, _depth + 1)[0] for v in list(obj)[:200]], counts
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj, counts
    clean, found = redact_text(str(obj))
    _merge(counts, found)
    return clean, counts
