"""Offline checks for extra_scans (Nuclei, NSE, OS detection, masscan) and pipeline wiring."""
import os, py_compile, subprocess, types
import scanner.extra_scans as ex

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

# ---- Nuclei parsing
N1 = ('{"template-id":"CVE-2021-41773","info":{"name":"Apache 2.4.49 Path Traversal","severity":"critical",'
      '"classification":{"cve-id":["cve-2021-41773"]}},"matched-at":"http://10.0.0.5:80/cgi-bin/x","host":"10.0.0.5"}')
N2 = '{"template-id":"tech-detect","info":{"name":"Tech Detect","severity":"weird"},"matched-at":"http://10.0.0.5:80"}'
f = ex.parse_nuclei_jsonl("\n".join([N1, "garbage line", N2, N1, "{not json"]))
check("nuclei: duplicates and garbage ignored", len(f) == 2)
check("nuclei: type prefixed", f[0]["type"] == "Nuclei: Apache 2.4.49 Path Traversal")
check("nuclei: severity kept", f[0]["severity"] == "critical")
check("nuclei: unknown severity becomes info", f[1]["severity"] == "info")
check("nuclei: CVE upper-cased", f[0]["cves"] == ["CVE-2021-41773"])
check("nuclei: url kept", f[0]["url"].endswith("/cgi-bin/x"))
check("nuclei: empty input", ex.parse_nuclei_jsonl("") == [] and ex.parse_nuclei_jsonl(None) == [])

# ---- Nuclei command and runner (subprocess mocked)
calls = []
real_run, real_which = ex.subprocess.run, ex.shutil.which
def fake_run(cmd, **kw):
    calls.append(cmd)
    return types.SimpleNamespace(stdout=N1, stderr="", returncode=0)
try:
    ex.subprocess.run, ex.shutil.which = fake_run, (lambda n: "/usr/bin/" + n)
    r = ex.run_nuclei_scan("10.0.0.5", 80, False)
    check("nuclei run: one finding parsed", len(r) == 1)
    check("nuclei run: http url", "http://10.0.0.5:80" in calls[-1])
    ex.run_nuclei_scan("10.0.0.5", 443, True)
    check("nuclei run: https for ssl port", "https://10.0.0.5:443" in calls[-1])
    c = calls[-1]
    check("nuclei cmd: JSON lines, no update check, no interactsh",
          "-jsonl" in c and "-duc" in c and "-ni" in c)
    check("nuclei cmd: info severity excluded",
          c[c.index("-severity") + 1] == "low,medium,high,critical")
    check("nuclei cmd: dos/fuzz/intrusive/bruteforce tags excluded",
          all(t in c[c.index("-etags") + 1] for t in ("dos", "fuzz", "intrusive", "bruteforce")))
    def timeout_run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 5, output=N1)
    ex.subprocess.run = timeout_run
    check("nuclei timeout keeps partial results", len(ex.run_nuclei_scan("10.0.0.5", 80, False)) == 1)
    ex.shutil.which = lambda n: None
    check("nuclei not installed returns empty", ex.run_nuclei_scan("10.0.0.5", 80, False) == [])
    ex.shutil.which = lambda n: "/usr/bin/" + n
    os.environ["AUTOPWN_SKIP_NUCLEI"] = "1"
    check("nuclei skip flag", ex.run_nuclei_scan("10.0.0.5", 80, False) == [])
finally:
    ex.subprocess.run, ex.shutil.which = real_run, real_which
    os.environ.pop("AUTOPWN_SKIP_NUCLEI", None)

# ---- NSE parsing
HOST = {"tcp": {
  445: {"script": {"smb-vuln-ms17-010": "VULNERABLE:\n  Remote Code Execution (CVE-2017-0143)\n  State: VULNERABLE",
                   "smb-vuln-x": "NOT VULNERABLE", "smb-os-discovery": "OS: Windows"}},
  21:  {"script": {"ftp-vsftpd-backdoor": "VULNERABLE:\n vsFTPd backdoor\n State: VULNERABLE (Exploitable)"}},
  80:  {"script": {"http-vuln-cve2011-3192": "Apache range DoS\n State: LIKELY VULNERABLE",
                   "vulners": "cpe:/a:apache:http_server:2.2.8:\n  CVE-2011-3192 7.8 https://vulners.com/cve/CVE-2011-3192\n  CVE-2010-0425 10.0 https://vulners.com/cve/CVE-2010-0425"}},
  22:  {"script": {"vulners": "cpe:/a:openbsd:openssh:4.7p1:\n  CVE-2008-5161 2.6 https://vulners.com/cve/CVE-2008-5161"}},
}}
n = ex.parse_nse_results(HOST)
by = {(x["type"], x["port"]): x for x in n}
check("nse: five findings, safe/not-vulnerable scripts skipped", len(n) == 5)
check("nse: VULNERABLE is high", by[("NSE: smb-vuln-ms17-010", 445)]["severity"] == "high")
check("nse: CVE extracted", "CVE-2017-0143" in by[("NSE: smb-vuln-ms17-010", 445)]["cves"])
check("nse: LIKELY VULNERABLE is medium", by[("NSE: http-vuln-cve2011-3192", 80)]["severity"] == "medium")
check("nse: vulners 10.0 is critical", by[("NSE: vulners", 80)]["severity"] == "critical")
check("nse: vulners 2.6 is low", by[("NSE: vulners", 22)]["severity"] == "low")
check("nse: NOT VULNERABLE skipped", ("NSE: smb-vuln-x", 445) not in by)
check("nse: no ports gives empty", ex.run_nse_scan("10.0.0.5", []) == [])

# ---- OS detection
o = ex.parse_os_output("Running: Linux 2.6.X\nOS CPE: cpe:/o:linux:linux_kernel:2.6\nOS details: Linux 2.6.9 - 2.6.33\n")
check("os: details parsed", o["status"] == "ok" and o["os"] == "Linux 2.6.9 - 2.6.33" and o["running"] == "Linux 2.6.X")
o = ex.parse_os_output("Aggressive OS guesses: Microsoft Windows 10 (95%), Windows 11 (90%)\n")
check("os: aggressive guess used", o["status"] == "ok" and o["os"].startswith("Microsoft Windows 10"))
check("os: unknown output", ex.parse_os_output("nothing here")["status"] == "unknown")
real_caps = ex.has_raw_socket_access
try:
    ex.has_raw_socket_access = lambda b: False
    check("os: skipped without raw socket access", ex.detect_os("10.0.0.5")["status"] == "skipped")
finally:
    ex.has_raw_socket_access = real_caps

# ---- masscan
check("masscan: list parsed", ex.parse_masscan_list("#masscan\nopen tcp 80 10.0.0.5 1\nopen tcp 8888 10.0.0.5 2\nopen udp 53 10.0.0.5 3\n# end") == [80, 8888])
real_run, real_which, real_caps = ex.subprocess.run, ex.shutil.which, ex.has_raw_socket_access
def fake_masscan(cmd, **kw):
    open(cmd[cmd.index("-oL") + 1], "w").write("open tcp 80 10.0.0.5 1\nopen tcp 9999 10.0.0.5 2\n")
    return types.SimpleNamespace(stdout="", stderr="", returncode=0)
try:
    ex.shutil.which = lambda n: "/usr/bin/" + n
    ex.has_raw_socket_access = lambda b: False
    check("masscan: skipped without raw socket access", ex.run_masscan_sweep("10.0.0.5", [80]) == [])
    ex.has_raw_socket_access = lambda b: True
    ex.subprocess.run = fake_masscan
    check("masscan: only ports outside known list returned", ex.run_masscan_sweep("10.0.0.5", [80]) == [9999])
finally:
    ex.subprocess.run, ex.shutil.which, ex.has_raw_socket_access = real_run, real_which, real_caps

# ---- compatibility with the report pipeline
import web_findings as wf, chart_data as cd
for finding in (f[0], by[("NSE: smb-vuln-ms17-010", 445)]):
    res = f"param={finding['parameter']} payload={finding['payload']} severity={finding['severity']} url={finding['url']}"
    parsed = wf.parse_fingerprint(finding["type"], res, finding.get("port", 80))
    check(f"report parser accepts '{finding['type'][:30]}'",
          bool(parsed) and parsed.get("type") == finding["type"]
          and str(parsed.get("severity")).lower() == finding["severity"])
    check("chart category is a string", isinstance(cd.categorize_web_type(finding["type"]), str))

# ---- pipeline wiring
src = open("scanner/recon_pipeline.py", encoding="utf-8").read()
for marker in ("from scanner.extra_scans import", "run_nuclei_scan", "run_nse_scan",
               "detect_os", "run_masscan_sweep", "open_ports_seen"):
    check(f"pipeline contains {marker}", marker in src)
try:
    py_compile.compile("scanner/recon_pipeline.py", doraise=True); ok = True
except Exception:
    ok = False
check("pipeline compiles", ok)

o = ex.parse_os_output("Aggressive OS guesses: A (97%), B (93%), C (92%), D (91%)\n")
check("os: only top 3 guesses kept", o["os"] == "A (97%), B (93%), C (92%)")
import chart_data as _cd
for _n, _c in (("NSE: vulners", "Software Supply Chain"),
               ("NSE: smb-vuln-ms17-010", "Software Supply Chain"),
               ("NSE: ssl-dh-params", "Cryptographic Failures"),
               ("Nuclei: CVE-2021-41773 Apache Path Traversal", "Broken Access Control")):
    check(f"category of {_n[:38]}", _cd.categorize_web_type(_n) == _c)
seen_kw = {}
rr, rw = ex.subprocess.run, ex.shutil.which
def cap(cmd, **kw):
    seen_kw.update(kw); seen_kw["cmd"] = cmd
    return types.SimpleNamespace(stdout="", stderr="", returncode=0)
try:
    ex.subprocess.run, ex.shutil.which = cap, (lambda n: "/usr/bin/" + n)
    os.environ["AUTOPWN_NUCLEI_TIMEOUT"] = "123"
    ex.run_nuclei_scan("10.0.0.5", 80, False)
    check("nuclei: timeout comes from AUTOPWN_NUCLEI_TIMEOUT", seen_kw.get("timeout") == 123)
    check("nuclei: faster rate limit and concurrency", "100" in seen_kw["cmd"] and "25" in seen_kw["cmd"])
    os.environ["AUTOPWN_NUCLEI_TIMEOUT"] = "bad"
    ex.run_nuclei_scan("10.0.0.5", 80, False)
    check("nuclei: bad timeout value falls back to 400", seen_kw.get("timeout") == 400)
    ex.run_nuclei_scan("10.0.0.5", 80, False, timeout=77)
    check("nuclei: explicit timeout argument wins", seen_kw.get("timeout") == 77)
finally:
    ex.subprocess.run, ex.shutil.which = rr, rw
    os.environ.pop("AUTOPWN_NUCLEI_TIMEOUT", None)
print(f"RESULT: {passed} passed, {failed} failed")
