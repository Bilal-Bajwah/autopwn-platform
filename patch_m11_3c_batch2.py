"""Part 11.3 Batch 2 - adds the remaining 8 probers, flips PROBER_STATUS to
all-implemented, wires them into redteam_plan.PROBERS, and extends the
mocked test suite with 3 scenarios each (24 new checks)."""
import pathlib

ROOT = pathlib.Path(".")


def patch_file(path, replacements, append=None):
    p = ROOT / path
    text = p.read_text()
    original = text
    for old, new in replacements:
        count = text.count(old)
        assert count == 1, f"{path}: expected 1 occurrence, found {count}:\n---\n{old[:300]}"
        text = text.replace(old, new, 1)
    if append:
        text = text + append
    backup = p.with_name(p.name + ".bak_m11_3c")
    backup.write_text(original)
    p.write_text(text)
    print(f"{path} patched OK (backup at {backup.name})")


# ---------------------------------------------------------------- redteam_probers.py

PROBERS_NEW_CODE = '''

# ================================================================== Batch 2

_TIMING_THRESHOLD_SECONDS = 4.0
_CMDI_MARKER = "AUTOPWN_CMDI_MARKER"
_SSRF_CANARY_MARKER_DEFAULT = "AUTOPWN_SSRF_CANARY"


def _flip_boolean_true_to_false(url):
    """Best-effort: turn a `1'='1` / `1=1`-style true clause embedded in a
    URL into a false one, so a boolean-blind confirmation has a
    contrasting request without needing a second stored payload."""
    replacements = [
        ("1' OR '1'='1", "1' OR '1'='2"),
        ("1'='1", "1'='2"),
        ("1=1", "1=2"),
    ]
    for true_part, false_part in replacements:
        if true_part in url:
            return url.replace(true_part, false_part, 1)
    return url


def sqli_boolean_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "SQL Injection (boolean-blind)".

    Non-destructive: TWO read-only GETs -- the stored true-condition
    target_url, and a derived false-condition variant (flips a `1=1`-style
    true clause in the query string to `1=2`), comparing response length.
    """
    _assert_allowed("sqli_boolean_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url} (true) and a derived false variant",
            "simulated", "", "low", {"dry_run": True})

    false_url = _flip_boolean_true_to_false(target_url)
    if false_url == target_url:
        return "inconclusive", _evidence(
            f"GET {target_url}", "", "no true/false clause pattern found to flip", "low")

    true_resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})
    false_resp, err = _get_with_retry(false_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {false_url}", "", "", "low", {"error": err})

    true_len = len(true_resp.content)
    false_len = len(false_resp.content)
    if true_len != false_len:
        return "confirmed", _evidence(
            f"GET {target_url} (true) vs {false_url} (false)",
            f"true={true_len} bytes, false={false_len} bytes",
            "response length differs between true/false conditions", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url} (true) vs {false_url} (false)",
        f"true={true_len} bytes, false={false_len} bytes", "", "medium")


def sqli_timing_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "SQL Injection (time-blind)".

    Non-destructive: ONE read-only GET against the stored target_url (which
    already contains the scanner's timing payload, e.g. SLEEP(5)), measuring
    wall-clock response time against a threshold.
    """
    _assert_allowed("sqli_timing_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would time GET {target_url}", "simulated", "", "low", {"dry_run": True})

    start = time.monotonic()
    resp, err = _get_with_retry(target_url, timeout=DEFAULT_TIMEOUT + 10, allow_redirects=False)
    elapsed = time.monotonic() - start
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    if elapsed >= _TIMING_THRESHOLD_SECONDS:
        return "confirmed", _evidence(
            f"GET {target_url}", f"HTTP {resp.status_code} in {elapsed:.2f}s",
            f"response time >= {_TIMING_THRESHOLD_SECONDS}s threshold", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url}", f"HTTP {resp.status_code} in {elapsed:.2f}s", "", "medium")


def cmdi_marker_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "Command Injection (RCE)".

    Non-destructive: ONE read-only GET re-hitting the stored target_url
    (which already embeds a safe `echo <marker>`-style payload), checking
    the response body for the marker text the scanner's payload printed.
    """
    _assert_allowed("cmdi_marker_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url}", "simulated", "", "low", {"dry_run": True})

    resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    body = resp.text or ""
    if _CMDI_MARKER in body:
        return "confirmed", _evidence(
            f"GET {target_url}", f"HTTP {resp.status_code}",
            f"marker '{_CMDI_MARKER}' echoed back", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url}", f"HTTP {resp.status_code}", "", "medium")


def ssti_marker_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "SSTI (Server-Side Template Injection)".

    Non-destructive: ONE read-only GET re-hitting the stored target_url
    (which already embeds the scanner's `{{7*7}}`-style arithmetic marker),
    checking whether the body shows the EVALUATED result (49) rather than
    the literal, unexecuted payload.
    """
    _assert_allowed("ssti_marker_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url}", "simulated", "", "low", {"dry_run": True})

    resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    body = resp.text or ""
    if "49" in body and "{{7*7}}" not in body:
        return "confirmed", _evidence(
            f"GET {target_url}", f"HTTP {resp.status_code}",
            "arithmetic marker evaluated to 49", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url}", f"HTTP {resp.status_code}", "", "medium")


def idor_safe_probe(target, target_detail, target_url):
    """[Batch 2] Confirms "Insecure Direct Object Reference (IDOR/BOLA, ...)".

    Non-destructive: re-requests the stored target_url using a SECOND,
    tester-owned account's credentials (never the original victim's), to
    see if that account can read an object it should not own. The second
    account's auth header must be supplied via the
    REDTEAM_IDOR_SECOND_ACCOUNT_HEADER env var (e.g.
    "Authorization: Bearer <token>"); without it, this probe cannot safely
    confirm and reports inconclusive rather than guessing.
    """
    _assert_allowed("idor_safe_probe")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")

    header_line = os.environ.get("REDTEAM_IDOR_SECOND_ACCOUNT_HEADER", "")
    if not header_line:
        return "inconclusive", _evidence(
            f"GET {target_url}", "",
            "REDTEAM_IDOR_SECOND_ACCOUNT_HEADER not set -- requires a tester-owned "
            "second account's credentials to confirm safely, cannot guess", "low")

    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url} with second-account header",
            "simulated", "", "low", {"dry_run": True})

    name, _, value = header_line.partition(":")
    headers = {name.strip(): value.strip()} if name and value else {}

    resp, err = _get_with_retry(target_url, headers=headers, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    if resp.status_code == 200:
        return "confirmed", _evidence(
            f"GET {target_url} (second account)", f"HTTP {resp.status_code}",
            "second account's credentials returned HTTP 200 for an object it should not own", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url} (second account)", f"HTTP {resp.status_code}", "", "medium")


def ssrf_safe_target_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "Server-Side Request Forgery (...)" variants.

    Non-destructive: ONE read-only GET re-hitting the stored target_url
    (which already points the target at a safe, non-sensitive internal
    probe/canary endpoint the scanner set up), checking the response for
    the canary marker that only comes back if the server-side fetch
    actually happened.
    """
    _assert_allowed("ssrf_safe_target_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url}", "simulated", "", "low", {"dry_run": True})

    marker = os.environ.get("REDTEAM_SSRF_CANARY_MARKER", _SSRF_CANARY_MARKER_DEFAULT)
    resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    body = resp.text or ""
    if marker in body:
        return "confirmed", _evidence(
            f"GET {target_url}", f"HTTP {resp.status_code}",
            f"canary marker '{marker}' present, server-side fetch reached the probe endpoint", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url}", f"HTTP {resp.status_code}", "", "medium")


def jwt_alg_none_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "JWT alg=none accepted".

    Non-destructive: ONE GET against the stored target_url, sending the
    scanner's forged alg=none token (never reused for anything beyond this
    single confirmation request) as a Bearer token, checking whether the
    server accepts it as valid auth.
    """
    _assert_allowed("jwt_alg_none_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")

    parts = _parse_target_detail(target_detail)
    token = parts.get("token", "")
    if not token:
        return "inconclusive", _evidence(
            f"GET {target_url}", "", "no forged alg=none token stored in target_detail", "low")

    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url} with forged alg=none token",
            "simulated", "", "low", {"dry_run": True})

    resp, err = _get_with_retry(
        target_url, headers={"Authorization": f"Bearer {token}"}, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    if resp.status_code == 200:
        return "confirmed", _evidence(
            f"GET {target_url} (forged alg=none token)", f"HTTP {resp.status_code}",
            "server accepted the alg=none forged token as valid auth", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url} (forged alg=none token)", f"HTTP {resp.status_code}", "", "medium")


def version_banner_confirm(target, target_detail, target_url):
    """[Batch 2] Confirms "Outdated PHP version" (and similar outdated
    server-banner findings).

    Non-destructive: ONE read-only GET re-hitting the stored target_url,
    checking whether the originally-recorded version string still appears
    in the response headers or body (e.g. X-Powered-By, Server).
    """
    _assert_allowed("version_banner_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")

    parts = _parse_target_detail(target_detail)
    version = parts.get("version", "")
    if not version:
        return "inconclusive", _evidence(
            f"GET {target_url}", "", "no version string stored in target_detail", "low")

    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url}", "simulated", "", "low", {"dry_run": True})

    resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
    body = resp.text or ""
    if version in headers_blob or version in body:
        return "confirmed", _evidence(
            f"GET {target_url}", f"HTTP {resp.status_code}",
            f"version string '{version}' still present in banner/body", "high")
    return "not_confirmed", _evidence(
        f"GET {target_url}", f"HTTP {resp.status_code}", "", "medium")
'''

patch_file(
    "redteam_probers.py",
    replacements=[
        ('    "sqli_boolean_confirm": "planned",', '    "sqli_boolean_confirm": "implemented",'),
        ('    "sqli_timing_confirm": "planned",', '    "sqli_timing_confirm": "implemented",'),
        ('    "cmdi_marker_confirm": "planned",', '    "cmdi_marker_confirm": "implemented",'),
        ('    "ssti_marker_confirm": "planned",', '    "ssti_marker_confirm": "implemented",'),
        ('    "idor_safe_probe": "planned",', '    "idor_safe_probe": "implemented",'),
        ('    "ssrf_safe_target_confirm": "planned",', '    "ssrf_safe_target_confirm": "implemented",'),
        ('    "jwt_alg_none_confirm": "planned",', '    "jwt_alg_none_confirm": "implemented",'),
        ('    "version_banner_confirm": "planned",', '    "version_banner_confirm": "implemented",'),
    ],
    append=PROBERS_NEW_CODE,
)

# ---------------------------------------------------------------- redteam_plan.py

OLD_PROBERS_DICT = '''PROBERS = {
    "sqli_error_confirm": redteam_probers.sqli_error_confirm,
    "nosqli_confirm": redteam_probers.nosqli_confirm,
    "mass_assignment_confirm": redteam_probers.mass_assignment_confirm,
    "exposed_file_head_confirm": redteam_probers.exposed_file_head_confirm,
}  # technique_id -> callable(target, target_detail, target_url) -> (status, evidence)'''

NEW_PROBERS_DICT = '''PROBERS = {
    "sqli_error_confirm": redteam_probers.sqli_error_confirm,
    "nosqli_confirm": redteam_probers.nosqli_confirm,
    "mass_assignment_confirm": redteam_probers.mass_assignment_confirm,
    "exposed_file_head_confirm": redteam_probers.exposed_file_head_confirm,
    "sqli_boolean_confirm": redteam_probers.sqli_boolean_confirm,
    "sqli_timing_confirm": redteam_probers.sqli_timing_confirm,
    "cmdi_marker_confirm": redteam_probers.cmdi_marker_confirm,
    "ssti_marker_confirm": redteam_probers.ssti_marker_confirm,
    "idor_safe_probe": redteam_probers.idor_safe_probe,
    "ssrf_safe_target_confirm": redteam_probers.ssrf_safe_target_confirm,
    "jwt_alg_none_confirm": redteam_probers.jwt_alg_none_confirm,
    "version_banner_confirm": redteam_probers.version_banner_confirm,
}  # technique_id -> callable(target, target_detail, target_url) -> (status, evidence)'''

patch_file("redteam_plan.py", replacements=[(OLD_PROBERS_DICT, NEW_PROBERS_DICT)])

# ---------------------------------------------------------------- test_redteam_probers.py

OLD_IMPORTS = '''import json
from unittest import mock'''
NEW_IMPORTS = '''import json
import os
from unittest import mock'''

OLD_REGISTRY_TEST = '''def test_prober_status_registry_has_all_12():
    check("PROBER_STATUS has 12 entries", len(rp.PROBER_STATUS) == 12)
    check("4 marked implemented", sum(1 for v in rp.PROBER_STATUS.values() if v == "implemented") == 4)
    check("8 marked planned", sum(1 for v in rp.PROBER_STATUS.values() if v == "planned") == 8)'''
NEW_REGISTRY_TEST = '''def test_prober_status_registry_has_all_12():
    check("PROBER_STATUS has 12 entries", len(rp.PROBER_STATUS) == 12)
    check("all 12 marked implemented", all(v == "implemented" for v in rp.PROBER_STATUS.values()))'''

MAIN_MARKER = '''
def main():'''

NEW_BATCH2_TESTS = '''
# ---------------------------------------------------------------- sqli_boolean_confirm

def test_sqli_boolean_confirmed():
    true_resp = _resp(200, "1 row returned")
    false_resp = _resp(200, "0 rows returned, nothing here")
    with mock.patch.object(requests, "get", side_effect=[true_resp, false_resp]):
        status, ev = rp.sqli_boolean_confirm("t", "param=id", "http://t/x.php?id=1' AND '1'='1")
    check("sqli_boolean confirmed status", status == "confirmed")


def test_sqli_boolean_not_confirmed():
    true_resp = _resp(200, "same length body")
    false_resp = _resp(200, "same length body")
    with mock.patch.object(requests, "get", side_effect=[true_resp, false_resp]):
        status, ev = rp.sqli_boolean_confirm("t", "param=id", "http://t/x.php?id=1' AND '1'='1")
    check("sqli_boolean not_confirmed status", status == "not_confirmed")


def test_sqli_boolean_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.Timeout("timed out")):
        status, ev = rp.sqli_boolean_confirm("t", "param=id", "http://t/x.php?id=1' AND '1'='1")
    check("sqli_boolean error status on timeout", status == "error")


# ---------------------------------------------------------------- sqli_timing_confirm

def test_sqli_timing_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "ok")), \\
         mock.patch.object(rp.time, "monotonic", side_effect=[0.0, 5.0]):
        status, ev = rp.sqli_timing_confirm("t", "param=id", "http://t/x.php?id=1 AND SLEEP(5)")
    check("sqli_timing confirmed status", status == "confirmed")


def test_sqli_timing_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "ok")), \\
         mock.patch.object(rp.time, "monotonic", side_effect=[0.0, 0.3]):
        status, ev = rp.sqli_timing_confirm("t", "param=id", "http://t/x.php?id=1 AND SLEEP(5)")
    check("sqli_timing not_confirmed status", status == "not_confirmed")


def test_sqli_timing_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.ConnectionError("refused")), \\
         mock.patch.object(rp.time, "monotonic", side_effect=[0.0, 1.0]):
        status, ev = rp.sqli_timing_confirm("t", "param=id", "http://t/x.php?id=1 AND SLEEP(5)")
    check("sqli_timing error status on connection error", status == "error")


# ---------------------------------------------------------------- cmdi_marker_confirm

def test_cmdi_marker_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, f"output: {rp._CMDI_MARKER} done")):
        status, ev = rp.cmdi_marker_confirm("t", "param=cmd", "http://t/ping.php?host=1.1.1.1;echo")
    check("cmdi confirmed status", status == "confirmed")


def test_cmdi_marker_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "normal output")):
        status, ev = rp.cmdi_marker_confirm("t", "param=cmd", "http://t/ping.php?host=1.1.1.1")
    check("cmdi not_confirmed status", status == "not_confirmed")


def test_cmdi_marker_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.Timeout("timed out")):
        status, ev = rp.cmdi_marker_confirm("t", "param=cmd", "http://t/ping.php?host=1.1.1.1")
    check("cmdi error status on timeout", status == "error")


# ---------------------------------------------------------------- ssti_marker_confirm

def test_ssti_marker_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "result: 49")):
        status, ev = rp.ssti_marker_confirm("t", "param=name", "http://t/greet?name={{7*7}}")
    check("ssti confirmed status", status == "confirmed")


def test_ssti_marker_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "result: {{7*7}}")):
        status, ev = rp.ssti_marker_confirm("t", "param=name", "http://t/greet?name={{7*7}}")
    check("ssti not_confirmed status", status == "not_confirmed")


def test_ssti_marker_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.ConnectionError("refused")):
        status, ev = rp.ssti_marker_confirm("t", "param=name", "http://t/greet?name={{7*7}}")
    check("ssti error status on connection error", status == "error")


# ---------------------------------------------------------------- idor_safe_probe

def test_idor_confirmed():
    with mock.patch.dict(os.environ, {"REDTEAM_IDOR_SECOND_ACCOUNT_HEADER": "Authorization: Bearer second-acct-token"}), \\
         mock.patch.object(requests, "get", return_value=_resp(200, '{"id": 42}')):
        status, ev = rp.idor_safe_probe("t", "-", "http://t/api/orders/42")
    check("idor confirmed status", status == "confirmed")


def test_idor_not_confirmed():
    with mock.patch.dict(os.environ, {"REDTEAM_IDOR_SECOND_ACCOUNT_HEADER": "Authorization: Bearer second-acct-token"}), \\
         mock.patch.object(requests, "get", return_value=_resp(403, "forbidden")):
        status, ev = rp.idor_safe_probe("t", "-", "http://t/api/orders/42")
    check("idor not_confirmed status", status == "not_confirmed")


def test_idor_no_second_account_header():
    env_without_header = dict(os.environ)
    env_without_header.pop("REDTEAM_IDOR_SECOND_ACCOUNT_HEADER", None)
    with mock.patch.dict(os.environ, env_without_header, clear=True):
        status, ev = rp.idor_safe_probe("t", "-", "http://t/api/orders/42")
    check("idor inconclusive without second-account header", status == "inconclusive")


# ---------------------------------------------------------------- ssrf_safe_target_confirm

def test_ssrf_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, f"reached: {rp._SSRF_CANARY_MARKER_DEFAULT}")):
        status, ev = rp.ssrf_safe_target_confirm("t", "-", "http://t/fetch?url=http://127.0.0.1:9191/canary")
    check("ssrf confirmed status", status == "confirmed")


def test_ssrf_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "nothing reached")):
        status, ev = rp.ssrf_safe_target_confirm("t", "-", "http://t/fetch?url=http://127.0.0.1:9191/canary")
    check("ssrf not_confirmed status", status == "not_confirmed")


def test_ssrf_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.ConnectionError("refused")):
        status, ev = rp.ssrf_safe_target_confirm("t", "-", "http://t/fetch?url=http://127.0.0.1:9191/canary")
    check("ssrf error status on connection error", status == "error")


# ---------------------------------------------------------------- jwt_alg_none_confirm

def test_jwt_alg_none_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, '{"user": "admin"}')):
        status, ev = rp.jwt_alg_none_confirm("t", "token=eyJhbGciOiJub25lIn0.e30.", "http://t/api/me")
    check("jwt confirmed status", status == "confirmed")


def test_jwt_alg_none_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(401, "unauthorized")):
        status, ev = rp.jwt_alg_none_confirm("t", "token=eyJhbGciOiJub25lIn0.e30.", "http://t/api/me")
    check("jwt not_confirmed status", status == "not_confirmed")


def test_jwt_alg_none_no_token():
    status, ev = rp.jwt_alg_none_confirm("t", "-", "http://t/api/me")
    check("jwt inconclusive without forged token", status == "inconclusive")


# ---------------------------------------------------------------- version_banner_confirm

def test_version_banner_confirmed():
    resp = _resp(200, "")
    resp.headers = {"X-Powered-By": "PHP/5.6.0"}
    with mock.patch.object(requests, "get", return_value=resp):
        status, ev = rp.version_banner_confirm("t", "version=PHP/5.6.0", "http://t/")
    check("version_banner confirmed status", status == "confirmed")


def test_version_banner_not_confirmed():
    resp = _resp(200, "")
    resp.headers = {"X-Powered-By": "PHP/8.3.0"}
    with mock.patch.object(requests, "get", return_value=resp):
        status, ev = rp.version_banner_confirm("t", "version=PHP/5.6.0", "http://t/")
    check("version_banner not_confirmed status", status == "not_confirmed")


def test_version_banner_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.Timeout("timed out")):
        status, ev = rp.version_banner_confirm("t", "version=PHP/5.6.0", "http://t/")
    check("version_banner error status on timeout", status == "error")

'''

patch_file(
    "test_redteam_probers.py",
    replacements=[
        (OLD_IMPORTS, NEW_IMPORTS),
        (OLD_REGISTRY_TEST, NEW_REGISTRY_TEST),
        (MAIN_MARKER, NEW_BATCH2_TESTS + MAIN_MARKER),
    ],
)

print("ALL THREE FILES PATCHED. Run: python3 test_redteam_probers.py")
