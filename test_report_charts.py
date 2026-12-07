import os, sys, tempfile
import report_charts as rc
import chart_data as cd

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)

TMP = tempfile.mkdtemp(prefix="charts_test_")
def png(name): return os.path.join(TMP, name + ".png")
def is_png(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(8) == b"\x89PNG\r\n\x1a\n" and os.path.getsize(path) > 1000
    except Exception:
        return False

SEV = {"Critical": 2, "High": 5, "Medium": 9, "Low": 4, "Info": 1}
VULNS = [
    {"id": 1, "severity": "Critical", "affected_service": "vsftpd 2.3.4"},
    {"id": 2, "severity": "High", "affected_service": "vsftpd 2.3.4"},
    {"id": 3, "severity": "Medium", "affected_service": "Apache httpd 2.2.8"},
    {"id": 4, "severity": "low", "affected_service": "N/A"},
    {"id": 5, "severity": None, "affected_service": ""},
]
REMS = [
    {"id": 1, "vulnerability_id": 1, "status": "failed"},
    {"id": 2, "vulnerability_id": 1, "status": "applied"},
    {"id": 3, "vulnerability_id": 2, "status": "pending_approval"},
]
WEB = [
    {"plugin_name": "SQL injection (error-based)", "plugin_result": "param=id payload=' severity=high"},
    {"plugin_name": "Missing security header: CSP", "plugin_result": "param=- payload=- severity=low"},
    {"plugin_name": "JWT weak secret", "plugin_result": "severity=critical"},
    {"plugin_name": "Fingerprint only", "plugin_result": "Apache 2.2.8"},
    {"plugin_name": "HTTP Verb Tampering", "plugin_result": "severity=High"},
]

# --- engine: normal data
check("gauge png", is_png(rc.chart_gauge(63, png("g1"))))
check("gauge zero", is_png(rc.chart_gauge(0, png("g0"))))
check("gauge 100", is_png(rc.chart_gauge(100, png("g100"))))
check("gauge clamps out of range", is_png(rc.chart_gauge(150, png("gh"))) and is_png(rc.chart_gauge(-5, png("gl"))))
check("gauge bad input", is_png(rc.chart_gauge("abc", png("gx"))))
check("donut png", is_png(rc.chart_severity_donut(SEV, png("d1"))))
check("donut single severity", is_png(rc.chart_severity_donut({"High": 3}, png("d2"))))
check("sev bar png", is_png(rc.chart_severity_bar(SEV, png("b1"))))
check("hbar png", is_png(rc.chart_hbar([("a", 3), ("b", 1)], png("h1"), title="t")))
check("hbar long label", is_png(rc.chart_hbar([("x" * 200, 5)], png("h2"), title="t")))
check("hbar single colour list", is_png(rc.chart_hbar([("a", 3), ("b", 2)], png("h3"), colors=["#2f9e44", "#c92a2a"], xmax=100)))
check("progress png", is_png(rc.chart_remediation_progress({"Fixed": 3, "Pending": 1, "Open": 4}, png("p1"))))
check("before/after png", is_png(rc.chart_before_after(80, 30, png("ba1"))))
check("before/after equal", is_png(rc.chart_before_after(40, 40, png("ba2"))))
check("trend png", is_png(rc.chart_trend([("#1", 80), ("#2", 60), ("#3", 35)], png("t1"))))
check("heatmap png", is_png(rc.chart_heatmap(["Injection", "Auth"], [[0, 2, 1, 0, 0], [1, 0, 0, 3, 0]], png("hm1"))))
check("roadmap png", is_png(rc.chart_roadmap_timeline(SEV, png("r1"))))
check("roadmap only low", is_png(rc.chart_roadmap_timeline({"Low": 2}, png("r2"))))

# --- engine: empty / degenerate data never raises
check("donut empty", is_png(rc.chart_severity_donut({}, png("e1"))))
check("donut all zero", is_png(rc.chart_severity_donut({"High": 0}, png("e2"))))
check("bar empty", is_png(rc.chart_severity_bar({}, png("e3"))))
check("hbar empty", is_png(rc.chart_hbar([], png("e4"), title="t")))
check("hbar all zero", is_png(rc.chart_hbar([("a", 0)], png("e5"))))
check("progress empty", is_png(rc.chart_remediation_progress({}, png("e6"))))
check("trend one point", is_png(rc.chart_trend([("#1", 50)], png("e7"))))
check("trend none", is_png(rc.chart_trend(None, png("e8"))))
check("heatmap empty", is_png(rc.chart_heatmap([], [], png("e9"))))
check("roadmap empty", is_png(rc.chart_roadmap_timeline({}, png("e10"))))
check("before/after zeros", is_png(rc.chart_before_after(0, 0, png("e11"))))

# --- helpers
check("normalize case", rc.normalize_severity("hIgH") == "High")
check("normalize none", rc.normalize_severity(None) == "Info")
check("normalize informational", rc.normalize_severity("Informational") == "Info")
check("normalize unknown", rc.normalize_severity("weird") == "Info")
check("index empty is 0", rc.exposure_index({}) == 0)
check("index bounded", 0 <= rc.exposure_index({"Critical": 999}) <= 100)
check("index monotonic", rc.exposure_index({"Low": 1}) < rc.exposure_index({"High": 1}) < rc.exposure_index({"Critical": 3}))
check("grade bands", [rc.grade_for_index(x) for x in (0, 30, 60, 90)] == ["Low", "Moderate", "High", "Critical"])
check("data uri", rc.to_data_uri(png("g1")).startswith("data:image/png;base64,"))

# --- chart_data
sc = cd.severity_counts(VULNS)
check("severity_counts", sc["Critical"] == 1 and sc["High"] == 1 and sc["Medium"] == 1 and sc["Low"] == 1 and sc["Info"] == 1)
check("bucket fixed", cd.remediation_bucket("applied") == "Fixed")
check("bucket pending", cd.remediation_bucket("pending_approval") == "Pending")
check("bucket open", cd.remediation_bucket("failed") == "Open" and cd.remediation_bucket(None) == "Open")
check("bucket other", cd.remediation_bucket("something_new") == "Other")
st = cd.remediation_status_counts(VULNS, REMS)
check("latest record wins (vuln 1 fixed)", st["Fixed"] == 1)
check("pending counted", st["Pending"] == 1)
check("no record is open", st["Open"] == 3)
check("status total equals vulns", sum(st.values()) == len(VULNS))
check("status without vulns", cd.remediation_status_counts([], REMS)["Fixed"] == 1)
b, a = cd.before_after_index(VULNS, REMS)
check("after lower than before when fixed", a < b)
b2, a2 = cd.before_after_index(VULNS, [])
check("no fixes means equal", b2 == a2)
ts = cd.top_services(VULNS)
check("top services order", ts[0] == ("vsftpd 2.3.4", 2))
check("top services unmapped", any(n == "Unmapped service" for n, _ in ts))
check("parse web", cd.parse_web_finding("X", "a severity=High b") == ("X", "High"))
check("parse web missing sev", cd.parse_web_finding("X", "nothing")[1] == "Info")
check("category injection", cd.categorize_web_type("SQL injection (error-based)") == "Injection")
check("category auth", cd.categorize_web_type("JWT weak secret") == "Authentication Failures")
check("category access", cd.categorize_web_type("HTTP Verb Tampering") == "Broken Access Control")
check("category misconfig", cd.categorize_web_type("Missing security header: CSP") == "Security Misconfiguration")
check("category crypto", cd.categorize_web_type("TLS certificate expired") == "Cryptographic Failures")
check("category other", cd.categorize_web_type("zzz") == "Other")
cats, mx = cd.web_severity_matrix(WEB)
check("matrix skips non-finding rows", sum(map(sum, mx)) == 4)
check("matrix shape", all(len(r) == len(rc.SEV_ORDER) for r in mx))
check("takeaways are text", all(isinstance(t, str) and t for t in (
    cd.takeaway_severity(SEV), cd.takeaway_severity({}), cd.takeaway_remediation(st),
    cd.takeaway_remediation({}), cd.takeaway_before_after(80, 30),
    cd.takeaway_before_after(0, 0), cd.takeaway_services(ts), cd.takeaway_services([]),
    cd.takeaway_web([("Injection", 3)]), cd.takeaway_web([]),
    cd.takeaway_trend([("#1", 80), ("#2", 40)]), cd.takeaway_trend([]))))
check("takeaway severity numbers", "16" in cd.takeaway_severity(SEV) or "21" in cd.takeaway_severity(SEV))
check("takeaway before/after percent", "-62%" in cd.takeaway_before_after(80, 30))

# --- orchestrator without a database
ex = cd.build_from_inputs(1, VULNS, REMS, WEB, os.path.join(TMP, "ex"), "executive", trend=[("#1", 80), ("#2", 40)])
check("executive keys", list(ex) == ["gauge", "severity_donut", "remediation", "before_after", "trend"])
check("executive files exist", all(is_png(v["path"]) for v in ex.values()))
check("executive captions", all(v["caption"] for v in ex.values()))
te = cd.build_from_inputs(1, VULNS, REMS, WEB, os.path.join(TMP, "te"), "technical")
check("technical keys", list(te) == ["severity_bar", "services", "web_heatmap", "roadmap"])
check("technical files exist", all(is_png(v["path"]) for v in te.values()))
em = cd.build_from_inputs(2, [], [], [], os.path.join(TMP, "em"), "executive")
check("empty scan still builds all executive charts", len(em) == 5 and all(is_png(v["path"]) for v in em.values()))
em2 = cd.build_from_inputs(2, [], [], [], os.path.join(TMP, "em2"), "technical")
check("empty scan still builds all technical charts", len(em2) == 4 and all(is_png(v["path"]) for v in em2.values()))
gs = cd.build_from_inputs(3, VULNS, REMS, WEB, os.path.join(TMP, "gs"), "executive", risk_score=71, risk_grade="High")
check("risk score override caption", "71" in gs["gauge"]["caption"])

print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
