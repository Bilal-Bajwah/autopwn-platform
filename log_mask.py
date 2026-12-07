"""Keeps one-time tokens out of the server logs.

A reset or verification link carries a secret in its path. Both the application
logger and the werkzeug access log print the path, so a log reader could use a
token that is still valid. The filter below keeps only the first 4 characters.
"""
import logging
import re

_PATTERN = re.compile(r"(/api/(?:reset-password|verify-email)/)([A-Za-z0-9_-]{4})[A-Za-z0-9_-]*")


class TokenMask(logging.Filter):
    def filter(self, record):
        try:
            text = record.getMessage()
        except Exception:
            return True
        masked = _PATTERN.sub(r"\1\2...", text)
        if masked != text:
            record.msg = masked
            record.args = ()
        return True


def install_token_mask():
    """Adds the filter once to the application and werkzeug loggers."""
    for name in ("autopwn", "werkzeug"):
        target = logging.getLogger(name)
        if not any(isinstance(item, TokenMask) for item in target.filters):
            target.addFilter(TokenMask())
