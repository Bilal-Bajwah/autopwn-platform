"""Part 11.3 Batch 1 - mocked tests for redteam_probers.py. No real network
calls: requests.get/post/head are monkeypatched per test."""
import json
import os
from unittest import mock

import requests

import redteam_probers as rp

passed = failed = 0


def check(label, ok):
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {label}")


def _resp(status=200, text="", content_length=None):
    r = mock.Mock()
    r.status_code = status
    r.text = text
    r.content = text.encode()
    r.headers = {"Content-Length": str(content_length)} if content_length is not None else {}
    r.close = mock.Mock()
    return r


# ---------------------------------------------------------------- sqli_error_confirm

def test_sqli_error_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "You have an error in your SQL syntax")):
        status, ev = rp.sqli_error_confirm("t", "port=80", "http://t/vuln.php?id=1")
    check("sqli confirmed status", status == "confirmed")
    check("sqli evidence has matched_pattern", json.loads(ev)["matched_pattern"] == "sql syntax")


def test_sqli_error_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "normal page, nothing weird")):
        status, ev = rp.sqli_error_confirm("t", "port=80", "http://t/vuln.php?id=1")
    check("sqli not_confirmed status", status == "not_confirmed")


def test_sqli_error_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.Timeout("timed out")):
        status, ev = rp.sqli_error_confirm("t", "port=80", "http://t/vuln.php?id=1")
    check("sqli error status on timeout", status == "error")
    check("sqli error evidence has error field", "error" in json.loads(ev))


def test_sqli_error_no_url():
    status, ev = rp.sqli_error_confirm("t", "port=80", "")
    check("sqli inconclusive with no target_url", status == "inconclusive")


# ---------------------------------------------------------------- nosqli_confirm

def test_nosqli_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "MongoError: query error occurred")):
        status, ev = rp.nosqli_confirm("t", "port=80", "http://t/api?q=1")
    check("nosqli confirmed status", status == "confirmed")


def test_nosqli_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "all good")):
        status, ev = rp.nosqli_confirm("t", "port=80", "http://t/api?q=1")
    check("nosqli not_confirmed status", status == "not_confirmed")


def test_nosqli_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.ConnectionError("refused")):
        status, ev = rp.nosqli_confirm("t", "port=80", "http://t/api?q=1")
    check("nosqli error status on connection error", status == "error")


# ---------------------------------------------------------------- mass_assignment_confirm

def test_mass_assignment_confirmed():
    baseline = _resp(200, "ok, created")
    attack = _resp(200, "ok, created, role=admin granted")
    with mock.patch.object(requests, "post", side_effect=[baseline, attack]):
        status, ev = rp.mass_assignment_confirm("t", "param=role", "http://t/api/users")
    check("mass_assignment confirmed status", status == "confirmed")
    check("mass_assignment evidence names field", "role" in json.loads(ev)["matched_pattern"])


def test_mass_assignment_not_confirmed():
    baseline = _resp(200, "ok, created")
    attack = _resp(200, "ok, created")
    with mock.patch.object(requests, "post", side_effect=[baseline, attack]):
        status, ev = rp.mass_assignment_confirm("t", "param=role", "http://t/api/users")
    check("mass_assignment not_confirmed status", status == "not_confirmed")


def test_mass_assignment_network_error():
    with mock.patch.object(requests, "post", side_effect=requests.Timeout("timed out")):
        status, ev = rp.mass_assignment_confirm("t", "param=role", "http://t/api/users")
    check("mass_assignment error status on timeout", status == "error")


# ---------------------------------------------------------------- exposed_file_head_confirm

def test_exposed_file_confirmed():
    with mock.patch.object(requests, "head", return_value=_resp(200, "", content_length=512)):
        status, ev = rp.exposed_file_head_confirm("t", "-", "http://t/.env")
    check("exposed_file confirmed status", status == "confirmed")
    check("exposed_file evidence has size", "512" in json.loads(ev)["response_signature"])


def test_exposed_file_not_confirmed():
    with mock.patch.object(requests, "head", return_value=_resp(404, "")):
        status, ev = rp.exposed_file_head_confirm("t", "-", "http://t/.env")
    check("exposed_file not_confirmed on 404", status == "not_confirmed")


def test_exposed_file_network_error():
    with mock.patch.object(requests, "head", side_effect=requests.ConnectionError("refused")), \
         mock.patch.object(requests, "get", side_effect=requests.ConnectionError("refused")):
        status, ev = rp.exposed_file_head_confirm("t", "-", "http://t/.env")
    check("exposed_file error status on connection error", status == "error")


# ---------------------------------------------------------------- safety / registry

def test_prober_status_registry_has_all_12():
    check("PROBER_STATUS has 12 entries", len(rp.PROBER_STATUS) == 12)
    check("all 12 marked implemented", all(v == "implemented" for v in rp.PROBER_STATUS.values()))


def test_defense_in_depth_assert_blocks_unknown_technique():
    try:
        rp._assert_allowed("not_a_real_technique_id")
        ok = False
    except AssertionError:
        ok = True
    check("assert rejects a technique not on the allow-list", ok)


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
    with mock.patch.object(requests, "get", return_value=_resp(200, "ok")), \
         mock.patch.object(rp.time, "monotonic", side_effect=[0.0, 5.0]):
        status, ev = rp.sqli_timing_confirm("t", "param=id", "http://t/x.php?id=1 AND SLEEP(5)")
    check("sqli_timing confirmed status", status == "confirmed")


def test_sqli_timing_not_confirmed():
    with mock.patch.object(requests, "get", return_value=_resp(200, "ok")), \
         mock.patch.object(rp.time, "monotonic", side_effect=[0.0, 0.3]):
        status, ev = rp.sqli_timing_confirm("t", "param=id", "http://t/x.php?id=1 AND SLEEP(5)")
    check("sqli_timing not_confirmed status", status == "not_confirmed")


def test_sqli_timing_network_error():
    with mock.patch.object(requests, "get", side_effect=requests.ConnectionError("refused")), \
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
    with mock.patch.dict(os.environ, {"REDTEAM_IDOR_SECOND_ACCOUNT_HEADER": "Authorization: Bearer second-acct-token"}), \
         mock.patch.object(requests, "get", return_value=_resp(200, '{"id": 42}')):
        status, ev = rp.idor_safe_probe("t", "-", "http://t/api/orders/42")
    check("idor confirmed status", status == "confirmed")


def test_idor_not_confirmed():
    with mock.patch.dict(os.environ, {"REDTEAM_IDOR_SECOND_ACCOUNT_HEADER": "Authorization: Bearer second-acct-token"}), \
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


def main():
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print(f"RESULT: {passed} passed, {failed} failed")


if __name__ == "__main__":
    main()
