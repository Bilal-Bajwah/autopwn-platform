#!/usr/bin/env python3
"""Tests for module 6: forgot / reset password (mail, link, throttle, routes, UI wiring)."""
import contextlib
import io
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


import auth_system
import notifier
from app import app

TOKEN = "T0kenForTestsOnly_abcdefghijklmnopqrstuvwxyz12"


def capture(fn, *args):
    sent = []
    original = notifier.send_email

    def fake(to_addr, subject, body, kind="general", dedupe_key=None, conn=None):
        sent.append({"to": to_addr, "subject": subject, "body": body, "kind": kind})
        return {"status": "sent"}

    notifier.send_email = fake
    try:
        fn(*args)
    finally:
        notifier.send_email = original
    return sent


# ---------------------------------------------------------------- mail
saved_base = os.environ.pop("AUTOPWN_BASE_URL", None)
try:
    mail = capture(auth_system.send_temp_password_email, "new.user@example.com", "Abcd1234!xyz90")
    check("temp mail: one e-mail goes through the notifier", len(mail) == 1)
    check("temp mail: it is addressed to the new user", bool(mail) and mail[0]["to"] == "new.user@example.com")
    check("temp mail: the password line is kept for the console fallback",
          bool(mail) and "Temporary password: Abcd1234!xyz90" in mail[0]["body"])
    check("temp mail: it says the password must be changed", bool(mail) and "must change" in mail[0]["body"])
    check("temp mail: the subject is one clean line",
          bool(mail) and mail[0]["subject"] and "\n" not in mail[0]["subject"])

    mail = capture(auth_system.send_password_reset_email, "new.user@example.com", TOKEN)
    check("reset mail: one e-mail goes through the notifier", len(mail) == 1)
    check("reset mail: the default link points to the local server",
          bool(mail) and ("Link: http://127.0.0.1:5000/api/reset-password/" + TOKEN) in mail[0]["body"])
    check("reset mail: the expiry is stated", bool(mail) and "1 hour" in mail[0]["body"])

    os.environ["AUTOPWN_BASE_URL"] = "https://autopwn.example.org/"
    mail = capture(auth_system.send_password_reset_email, "new.user@example.com", TOKEN)
    check("reset mail: AUTOPWN_BASE_URL is used for the link",
          bool(mail) and ("https://autopwn.example.org/api/reset-password/" + TOKEN) in mail[0]["body"])
    check("reset mail: no double slash after the base URL", bool(mail) and "org//" not in mail[0]["body"])
finally:
    os.environ.pop("AUTOPWN_BASE_URL", None)
    if saved_base is not None:
        os.environ["AUTOPWN_BASE_URL"] = saved_base

original_send = notifier.send_email


def boom(*args, **kwargs):
    raise RuntimeError("smtp down")


notifier.send_email = boom
buffer = io.StringIO()
survived = True
try:
    with contextlib.redirect_stdout(buffer):
        auth_system.send_password_reset_email("new.user@example.com", TOKEN)
except Exception:
    survived = False
finally:
    notifier.send_email = original_send
check("fallback: a failing notifier does not raise", survived)
check("fallback: the link is printed to the console instead", TOKEN in buffer.getvalue())

def suppressed_send(*args, **kwargs):
    return {"status": "suppressed", "detail": "reserved test domain"}


notifier.send_email = suppressed_send
buffer = io.StringIO()
try:
    with contextlib.redirect_stdout(buffer):
        auth_system.send_temp_password_email("someone@example.com", "Zz9Temp-Pass12")
finally:
    notifier.send_email = original_send
check("suppressed: an undelivered message is printed to the console",
      "Temporary password: Zz9Temp-Pass12" in buffer.getvalue())

notifier.send_email = lambda *a, **k: {"status": "sent", "detail": ""}
buffer = io.StringIO()
try:
    with contextlib.redirect_stdout(buffer):
        auth_system.send_temp_password_email("someone@company.org", "Zz9Temp-Pass12")
finally:
    notifier.send_email = original_send
check("sent: a delivered message is not printed to the console", "Zz9Temp-Pass12" not in buffer.getvalue())

source = open(os.path.join(HERE, "auth_system.py")).read()
check("source: the old console-only temp password print is gone", "[TEMP PASSWORD EMAIL]" not in source)
check("source: the old console-only reset print is gone", "[PASSWORD RESET EMAIL]" not in source)
check("source: forgot-password asks the throttle before creating a token", "_reset_rate_limited(email)" in source)

# ---------------------------------------------------------------- throttle
os.environ.pop("AUTOPWN_RESET_RATE_MAX", None)
os.environ.pop("AUTOPWN_RESET_RATE_WINDOW", None)
check("rate: defaults are 5 requests per 3600 seconds", auth_system._reset_limits() == (5, 3600))
os.environ["AUTOPWN_RESET_RATE_MAX"] = "abc"
os.environ["AUTOPWN_RESET_RATE_WINDOW"] = "xyz"
check("rate: non-numeric settings fall back to the defaults", auth_system._reset_limits() == (5, 3600))
os.environ["AUTOPWN_RESET_RATE_MAX"] = "3"
os.environ.pop("AUTOPWN_RESET_RATE_WINDOW", None)
try:
    with app.test_request_context("/api/forgot-password", environ_base={"REMOTE_ADDR": "10.9.8.7"}):
        auth_system._reset_rate_clear()
        first = [auth_system._reset_rate_limited("a@example.com") for _ in range(4)]
        check("rate: the first three requests for one e-mail pass", first[:3] == [False, False, False])
        check("rate: the fourth request is throttled", first[3] is True)
        check("rate: another e-mail from the same IP is not affected",
              auth_system._reset_rate_limited("b@example.com") is False)
        many = [auth_system._reset_rate_limited("u%d@example.com" % i) for i in range(10)]
        check("rate: one IP can reach its own cap", many[:8] == [False] * 8)
        check("rate: one IP cannot mail-bomb many accounts", many[8] is True)
        with auth_system._reset_lock:
            for key in list(auth_system._reset_hits):
                auth_system._reset_hits[key] = [t - 7200 for t in auth_system._reset_hits[key]]
        check("rate: old requests leave the window", auth_system._reset_rate_limited("a@example.com") is False)
    with app.test_request_context("/api/forgot-password", environ_base={"REMOTE_ADDR": "10.9.8.8"}):
        auth_system._reset_rate_clear()
        check("rate: a different IP starts clean", auth_system._reset_rate_limited("c@example.com") is False)
finally:
    os.environ.pop("AUTOPWN_RESET_RATE_MAX", None)
    auth_system._reset_rate_clear()

# ---------------------------------------------------------------- routes (read-only against the database)
client = app.test_client()

response = client.get("/api/reset-password/" + TOKEN)
location = response.headers.get("Location", "")
check("route: the e-mailed link redirects to the app", response.status_code == 302, "(got %s)" % response.status_code)
check("route: the token travels in the URL fragment", location.endswith("/dashboard#reset=" + TOKEN), "(got %s)" % location)
check("route: the redirect is not cached", "no-store" in response.headers.get("Cache-Control", ""))
check("route: a malformed token is refused", client.get("/api/reset-password/short").status_code == 400)

response = client.post("/api/reset-password/" + TOKEN, json={"new_password": "Str0ngPassw0rd!"})
check("route: an unknown token is rejected", response.status_code == 400, "(got %s)" % response.status_code)
check("route: the unknown-token message is generic", "Invalid or unknown" in response.get_data(as_text=True))

unknown = client.post("/api/forgot-password", json={"email": "nobody.at.all@example.invalid"})
malformed = client.post("/api/forgot-password", json={"email": "not-an-email"})
empty = client.post("/api/forgot-password")
check("route: an unknown e-mail gets the generic answer", unknown.status_code == 200)
check("route: a malformed e-mail gets the same answer",
      malformed.status_code == 200 and malformed.get_json() == unknown.get_json())
check("route: a missing body gets the same answer",
      empty.status_code == 200 and empty.get_json() == unknown.get_json())

# ---------------------------------------------------------------- UI wiring
html = open(os.path.join(HERE, "templates", "index.html")).read()
check("ui: the login form has a forgot-password link", 'id="forgotLink"' in html)
check("ui: the forgot screen exists", 'id="viewForgot"' in html and 'id="forgotForm"' in html)
check("ui: the reset screen exists", 'id="viewReset"' in html and 'id="resetForm"' in html)
check("ui: the forgot form calls the API", "/api/forgot-password" in html)
check("ui: the reset form calls the API with the token", "'/api/reset-password/' + encodeURIComponent(resetToken)" in html)
check("ui: boot reads the token from the URL fragment", "#reset=" in html or "reset=([A-Za-z0-9_-]" in html)
check("ui: the token is removed from the address bar", "history.replaceState" in html)
check("ui: the token is never logged", "console.log(resetToken" not in html)
check("ui: the token is never stored in browser storage",
      "localStorage.setItem('reset" not in html and "sessionStorage.setItem('reset" not in html)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
