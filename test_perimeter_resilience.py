"""Tests for the m9t perimeter/firewall resilience checks (IP-spoofing
header trust, rate-limit bypass via header rotation) using a mock
session, plus remediation KB coverage for the new finding types."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner.webvuln_scan import check_ip_spoofing_header_trust, check_rate_limit_bypass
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


BASE = "http://192.168.1.1/admin"


# ---- check_ip_spoofing_header_trust ----
class VulnerableSession:
    """Denies plain requests, but opens up when a spoof header is set."""
    def get(self, url, headers=None, timeout=None, allow_redirects=True):
        headers = headers or {}
        if any(h in headers for h in
               ("X-Forwarded-For", "X-Real-IP", "X-Originating-IP",
                "X-Forwarded", "X-Client-IP", "True-Client-IP")):
            return FakeResp(200, "Welcome, admin dashboard", url)
        return FakeResp(403, "Forbidden", url)

findings = check_ip_spoofing_header_trust(BASE, VulnerableSession())
check("detects header-trust bypass when present", len(findings) == 1)
if findings:
    check("finding type is correct", findings[0]["type"] == "IP Spoofing Header Trust")
    check("finding severity is high", findings[0]["severity"] == "high")


class SafeSession:
    """Always denies, regardless of spoofed headers."""
    def get(self, url, headers=None, timeout=None, allow_redirects=True):
        return FakeResp(403, "Forbidden", url)

findings2 = check_ip_spoofing_header_trust(BASE, SafeSession())
check("no finding when headers are correctly ignored", findings2 == [])


class OpenByDefaultSession:
    """Not access-controlled at all on plain request -- nothing to bypass."""
    def get(self, url, headers=None, timeout=None, allow_redirects=True):
        return FakeResp(200, "public page", url)

findings3 = check_ip_spoofing_header_trust(BASE, OpenByDefaultSession())
check("no finding when baseline is already open (nothing to bypass)", findings3 == [])

check("no session returns empty", check_ip_spoofing_header_trust(BASE, None) == [])


# ---- check_rate_limit_bypass ----
class BypassableLimiterSession:
    """Throttles a constant source after a few requests, but resets the
    counter whenever X-Forwarded-For changes (keys on the header)."""
    def __init__(self):
        self.seen_ips = {}

    def get(self, url, headers=None, timeout=None, allow_redirects=True):
        headers = headers or {}
        key = headers.get("X-Forwarded-For", "__constant__")
        self.seen_ips[key] = self.seen_ips.get(key, 0) + 1
        if self.seen_ips[key] > 2:
            return FakeResp(429, "rate limit exceeded", url)
        return FakeResp(200, "ok", url)

findings4 = check_rate_limit_bypass(BASE, BypassableLimiterSession())
check("detects rate-limit bypass via header rotation", len(findings4) == 1)
if findings4:
    check("finding type is correct", findings4[0]["type"] == "Rate Limit Bypass (header rotation)")


class RobustLimiterSession:
    """Throttles based on a fixed counter regardless of headers (keys on
    real source IP server-side, not the header)."""
    def __init__(self):
        self.count = 0

    def get(self, url, headers=None, timeout=None, allow_redirects=True):
        self.count += 1
        if self.count > 2:
            return FakeResp(429, "rate limit exceeded", url)
        return FakeResp(200, "ok", url)

findings5 = check_rate_limit_bypass(BASE, RobustLimiterSession())
check("no finding when limiter is robust to header rotation", findings5 == [])


class NoLimiterSession:
    """No rate limiting observed at all -- out of scope for this check."""
    def get(self, url, headers=None, timeout=None, allow_redirects=True):
        return FakeResp(200, "ok", url)

findings6 = check_rate_limit_bypass(BASE, NoLimiterSession())
check("no finding when no rate limiting exists at all (separate check's job)", findings6 == [])

check("no session returns empty", check_rate_limit_bypass(BASE, None) == [])


# ---- remediation KB coverage ----
check("remediation exists for IP Spoofing Header Trust",
      kb.get_remediation("IP Spoofing Header Trust") is not None)
check("remediation exists for Rate Limit Bypass (header rotation)",
      kb.get_remediation("Rate Limit Bypass (header rotation)") is not None)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
