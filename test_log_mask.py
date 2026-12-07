#!/usr/bin/env python3
"""Tests for the token log mask and the readable auth links."""
import io
import logging
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(HERE)

passed = 0
failed = 0


def check(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print("  [PASS] " + name)
    else:
        failed += 1
        print("  [FAIL] " + name + ((" " + detail) if detail else ""))


import log_mask
from app import app

TOKEN = "TF947n6EGMpOTlJ1vnb6-m9Nmlw3mevaZP8IU8fDQXg"


def emit(name, message, *args):
    target = logging.getLogger(name)
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    old_level = target.level
    target.setLevel(logging.INFO)
    target.addHandler(handler)
    try:
        target.info(message, *args)
    finally:
        target.removeHandler(handler)
        target.setLevel(old_level)
    return buffer.getvalue()


out = emit("autopwn", "-> GET /api/reset-password/" + TOKEN + " from 127.0.0.1")
check("app log: the token is hidden", TOKEN not in out)
check("app log: the first 4 characters stay for debugging", "/api/reset-password/TF94..." in out)

out = emit("werkzeug", '127.0.0.1 - - [21/Nov/2026] "GET /api/reset-password/%s HTTP/1.1" 302 -', TOKEN)
check("werkzeug log: the token is hidden", TOKEN not in out)
check("werkzeug log: the rest of the line is intact", 'HTTP/1.1" 302 -' in out)

out = emit("autopwn", "<- GET /api/verify-email/" + TOKEN + " [200] 1.0ms")
check("verify-email links are masked too", TOKEN not in out and "/api/verify-email/TF94..." in out)

out = emit("autopwn", "-> POST /api/login from 127.0.0.1")
check("other paths are not changed", "POST /api/login from 127.0.0.1" in out)

out = emit("autopwn", "100% done for /api/reset-password/" + TOKEN)
check("a percent sign in the text does not break the filter", TOKEN not in out and "100% done" in out)

log_mask.install_token_mask()
log_mask.install_token_mask()
for name in ("autopwn", "werkzeug"):
    count = sum(1 for item in logging.getLogger(name).filters if isinstance(item, log_mask.TokenMask))
    check("install is idempotent for " + name, count == 1, "(got %d)" % count)

app_source = open(os.path.join(HERE, "app.py")).read()
check("wiring: app.py installs the mask", "install_token_mask()" in app_source)

html = open(os.path.join(HERE, "templates", "index.html")).read()
check("css: the auth links have a readable colour", "autopwn-auth-links" in html and "#8ab4ff" in html)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
