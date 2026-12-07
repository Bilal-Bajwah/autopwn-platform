"""Part 11.3 Batch 1 - Live, allow-listed, non-destructive confirmation
probers. Called ONLY from redteam_plan.run_plan_item, which already calls
redteam_guard.check(technique_id, target) before invoking any prober here.
Each prober re-asserts allow-list membership itself (defense in depth) in
case a future code path ever calls one of these directly.

DRY_RUN (env var REDTEAM_DRY_RUN=1) simulates without touching the real
target -- safe for demos.

Every probe uses a short timeout with exactly one retry on network error,
then reports status="error" -- it never hangs or crashes run_plan_item.
"""
import json
import os
import time
from datetime import datetime, timezone

import requests

import redteam_catalog

DEFAULT_TIMEOUT = 8
RETRY_DELAY = 1.0
# Not yet consumed anywhere: no bulk "run every item in a plan" loop exists
# yet, only single-item run_plan_item(). A future bulk runner should
# time.sleep(redteam_probers.INTER_PROBE_DELAY) between calls.
INTER_PROBE_DELAY = float(os.environ.get("REDTEAM_INTER_PROBE_DELAY", "1.0"))

PROBER_STATUS = {
    "sqli_error_confirm": "implemented",
    "nosqli_confirm": "implemented",
    "mass_assignment_confirm": "implemented",
    "exposed_file_head_confirm": "implemented",
    "sqli_boolean_confirm": "implemented",
    "sqli_timing_confirm": "implemented",
    "cmdi_marker_confirm": "implemented",
    "ssti_marker_confirm": "implemented",
    "idor_safe_probe": "implemented",
    "ssrf_safe_target_confirm": "implemented",
    "jwt_alg_none_confirm": "implemented",
    "version_banner_confirm": "implemented",
}


def _dry_run():
    return os.environ.get("REDTEAM_DRY_RUN", "0") == "1"


def _assert_allowed(technique_id):
    """Defense in depth: redteam_guard.check already enforced this before
    the prober was called; this assert catches any future code path that
    forgets the guard."""
    assert redteam_catalog.is_allowed(technique_id), (
        f"{technique_id} is not on the non-destructive allow-list -- "
        "refusing to probe even though this function was invoked directly"
    )


def _evidence(request_summary, response_signature, matched_pattern, confidence, extra=None):
    e = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_summary": request_summary,
        "response_signature": response_signature,
        "matched_pattern": matched_pattern,
        "confidence": confidence,
    }
    if extra:
        e.update(extra)
    return json.dumps(e)


def _parse_target_detail(target_detail):
    parts = {}
    for chunk in (target_detail or "").split():
        if "=" in chunk:
            k, _, v = chunk.partition("=")
            parts[k] = v
    return parts


def _get_with_retry(url, timeout=DEFAULT_TIMEOUT, retries=1, **kwargs):
    last_err = None
    for attempt in range(retries + 1):
        try:
            return requests.get(url, timeout=timeout, **kwargs), None
        except (requests.Timeout, requests.ConnectionError) as e:
            last_err = str(e)
            if attempt < retries:
                time.sleep(RETRY_DELAY)
    return None, last_err


def _post_with_retry(url, timeout=DEFAULT_TIMEOUT, retries=1, **kwargs):
    last_err = None
    for attempt in range(retries + 1):
        try:
            return requests.post(url, timeout=timeout, **kwargs), None
        except (requests.Timeout, requests.ConnectionError) as e:
            last_err = str(e)
            if attempt < retries:
                time.sleep(RETRY_DELAY)
    return None, last_err


def _head_with_retry(url, timeout=DEFAULT_TIMEOUT, retries=1):
    """HEAD first; if the server errors on HEAD (some servers don't
    implement it), fall back to a streamed GET that never reads the body."""
    last_err = None
    for attempt in range(retries + 1):
        try:
            return requests.head(url, timeout=timeout, allow_redirects=False), None
        except (requests.Timeout, requests.ConnectionError):
            try:
                resp = requests.get(url, timeout=timeout, allow_redirects=False, stream=True)
                resp.close()
                return resp, None
            except (requests.Timeout, requests.ConnectionError) as e:
                last_err = str(e)
                if attempt < retries:
                    time.sleep(RETRY_DELAY)
    return None, last_err


_SQL_ERROR_SIGNATURES = (
    "sql syntax", "mysql_fetch", "ora-01756", "sqlite3.operationalerror",
    "unclosed quotation mark", "pg::syntaxerror", "warning: pg_",
)


def sqli_error_confirm(target, target_detail, target_url):
    """[Batch 1] Confirms "SQL Injection (error-based)".

    Non-destructive: ONE read-only GET against the stored target_url
    (the exact URL the scanner's original payload hit), checking for a
    database error signature in the body. No write/mutation of any kind.
    """
    _assert_allowed("sqli_error_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url}", "simulated", "", "low", {"dry_run": True})

    resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    body = (resp.text or "").lower()
    for sig in _SQL_ERROR_SIGNATURES:
        if sig in body:
            return "confirmed", _evidence(
                f"GET {target_url}",
                f"HTTP {resp.status_code}, {len(resp.content)} bytes", sig, "high")
    return "not_confirmed", _evidence(
        f"GET {target_url}", f"HTTP {resp.status_code}, {len(resp.content)} bytes", "", "medium")


def nosqli_confirm(target, target_detail, target_url):
    """[Batch 1] Confirms "NoSQL Injection".

    Non-destructive: ONE read-only GET re-hitting the stored target_url,
    checking for a Mongo/NoSQL error surfaced in the body (same signal the
    scanner itself used to flag it).
    """
    _assert_allowed("nosqli_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would GET {target_url}", "simulated", "", "low", {"dry_run": True})

    resp, err = _get_with_retry(target_url, allow_redirects=False)
    if err:
        return "error", _evidence(f"GET {target_url}", "", "", "low", {"error": err})

    body = (resp.text or "").lower()
    if "error" in body and "mongo" in body:
        return "confirmed", _evidence(
            f"GET {target_url}", f"HTTP {resp.status_code}", "mongo error surfaced", "high")
    return "not_confirmed", _evidence(f"GET {target_url}", f"HTTP {resp.status_code}", "", "medium")


def mass_assignment_confirm(target, target_detail, target_url):
    """[Batch 1] Confirms "Mass Assignment (...)".

    Non-destructive: ONE baseline JSON POST and ONE JSON POST with the
    original extra privileged field (never PUT/PATCH/DELETE here, to
    minimize side effects on the live target). Confirms only if the extra
    field is echoed back distinctly from the baseline response.
    """
    _assert_allowed("mass_assignment_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")

    parts = _parse_target_detail(target_detail)
    key = parts.get("param", "role")

    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would POST {target_url} with extra field '{key}'",
            "simulated", "", "low", {"dry_run": True})

    base_fields = {"username": "autopwn_probe_user", "email": "autopwn_probe@example.com"}
    baseline, err = _post_with_retry(target_url, json=base_fields)
    if err:
        return "error", _evidence(f"POST {target_url}", "", "", "low", {"error": err})

    payload = dict(base_fields, **{key: "admin"})
    resp, err = _post_with_retry(target_url, json=payload)
    if err:
        return "error", _evidence(f"POST {target_url}", "", "", "low", {"error": err})

    baseline_body = (baseline.text or "").lower()
    body = (resp.text or "").lower()
    if key.lower() in body and key.lower() not in baseline_body:
        return "confirmed", _evidence(
            f"POST {target_url} (field={key})",
            f"HTTP {resp.status_code}, {len(resp.content)} bytes",
            f"'{key}' echoed back, absent from baseline", "high")
    return "not_confirmed", _evidence(
        f"POST {target_url} (field={key})",
        f"HTTP {resp.status_code}, {len(resp.content)} bytes", "", "medium")


def exposed_file_head_confirm(target, target_detail, target_url):
    """[Batch 1] Confirms "Sensitive file exposed: <path>" and "CI/CD
    Pipeline Configuration Exposed".

    Non-destructive: a single HEAD (falling back to a streamed, unread GET
    if the server rejects HEAD) against the stored target_url. Only checks
    status code and Content-Length -- never downloads or stores the actual
    file content.
    """
    _assert_allowed("exposed_file_head_confirm")
    if not target_url:
        return "inconclusive", _evidence(
            "no target_url stored for this finding (pre-11.3a scan data)", "", "", "low")
    if _dry_run():
        return "inconclusive", _evidence(
            f"DRY_RUN: would HEAD {target_url}", "simulated", "", "low", {"dry_run": True})

    resp, err = _head_with_retry(target_url)
    if err:
        return "error", _evidence(f"HEAD {target_url}", "", "", "low", {"error": err})

    content_length = resp.headers.get("Content-Length")
    size_desc = f"{content_length} bytes (Content-Length)" if content_length else "size unknown"
    if resp.status_code == 200:
        return "confirmed", _evidence(
            f"HEAD {target_url}", f"HTTP 200, {size_desc}", "status=200", "high")
    return "not_confirmed", _evidence(
        f"HEAD {target_url}", f"HTTP {resp.status_code}, {size_desc}", "", "medium")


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
