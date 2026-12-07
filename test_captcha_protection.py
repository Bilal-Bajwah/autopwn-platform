"""Tests for the m9u check_captcha_protection check: confirms presence
detection and server-side-enforcement detection, using mock sessions
only -- no real CAPTCHA is ever solved or bypassed."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner.webvuln_scan import check_captcha_protection
import remediation_kb as kb

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


class FakeResp:
    def __init__(self, status_code=200, text="", url="http://t/"):
        self.status_code = status_code
        self.text = text
        self.url = url


BASE = "http://192.168.1.1/"


class NoCaptchaSession:
    """Login page exists, no captcha markup anywhere."""
    def get(self, url, timeout=None, allow_redirects=True):
        if "login" in url:
            return FakeResp(200, "<form action='/login'><input name='password'></form>", url)
        return FakeResp(404, "", url)

    def post(self, url, data=None, timeout=None, allow_redirects=True):
        return FakeResp(200, "welcome", url)

findings = check_captcha_protection(BASE, NoCaptchaSession())
check("detects missing CAPTCHA on a login form", any(f["type"] == "Missing CAPTCHA/Bot Protection" for f in findings))


class CaptchaPresentButUnenforcedSession:
    """Login page has a recaptcha widget, but the action endpoint accepts
    submission even with no captcha field sent at all."""
    def get(self, url, timeout=None, allow_redirects=True):
        if "login" in url:
            return FakeResp(200,
                '<form action="/do-login"><input name="password">'
                '<div class="g-recaptcha" data-sitekey="x"></div></form>', url)
        return FakeResp(404, "", url)

    def post(self, url, data=None, timeout=None, allow_redirects=True):
        return FakeResp(200, "welcome back", url)  # accepted with no captcha token at all

findings2 = check_captcha_protection(BASE, CaptchaPresentButUnenforcedSession())
check("does not flag missing-widget when captcha markup is present",
      not any(f["type"] == "Missing CAPTCHA/Bot Protection" for f in findings2))
check("flags server-side non-enforcement when present-but-unchecked",
      any(f["type"] == "CAPTCHA Not Enforced Server-Side" for f in findings2))


class CaptchaProperlyEnforcedSession:
    """Login page has recaptcha, and the server correctly rejects a
    submission with no captcha token."""
    def get(self, url, timeout=None, allow_redirects=True):
        if "login" in url:
            return FakeResp(200,
                '<form action="/do-login"><input name="password">'
                '<div class="h-captcha" data-sitekey="x"></div></form>', url)
        return FakeResp(404, "", url)

    def post(self, url, data=None, timeout=None, allow_redirects=True):
        return FakeResp(400, "captcha required", url)

findings3 = check_captcha_protection(BASE, CaptchaProperlyEnforcedSession())
check("no finding when CAPTCHA is present and properly enforced", findings3 == [])


class NoSensitiveFormSession:
    """Nothing login/signup/reset-like exists anywhere -- out of scope."""
    def get(self, url, timeout=None, allow_redirects=True):
        if url == BASE:
            return FakeResp(200, "<h1>Welcome to my public blog</h1>", url)
        return FakeResp(404, "", url)

    def post(self, url, data=None, timeout=None, allow_redirects=True):
        return FakeResp(404, "", url)

findings4 = check_captcha_protection(BASE, NoSensitiveFormSession())
check("no finding when there is no sensitive form at all", findings4 == [])

check("no session returns empty", check_captcha_protection(BASE, None) == [])

check("remediation exists for Missing CAPTCHA/Bot Protection",
      kb.get_remediation("Missing CAPTCHA/Bot Protection") is not None)
check("remediation exists for CAPTCHA Not Enforced Server-Side",
      kb.get_remediation("CAPTCHA Not Enforced Server-Side") is not None)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
