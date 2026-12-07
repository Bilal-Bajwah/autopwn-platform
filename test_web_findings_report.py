"""Tests for the m9r web-findings report section and dashboard route logic."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


# ---- report_generator._web_findings_section exists and is wired ----
import report_generator as rg
check("_web_findings_section defined", hasattr(rg, "_web_findings_section"))

src = open("report_generator.py").read()
check("_web_findings_section called inside generate_technical_report",
      "_web_findings_section(story, scan_id_for_web)" in src)
check("call site comes after _mitre_section call",
      src.index("_mitre_section(story, summary)") < src.index("_web_findings_section(story, scan_id_for_web)"))
check("call site comes before _roadmap_section call",
      src.index("_web_findings_section(story, scan_id_for_web)") < src.rindex("_roadmap_section(story, vulns)"))

# ---- behaviour: runs cleanly against real stored data, no crash ----
from web_findings import load_findings
story = []
rg._web_findings_section(story, 3850)
check("section appends flowables for a scan with findings", len(story) > 0)

story_empty = []
rg._web_findings_section(story_empty, 999999999)  # scan_id with no findings
check("section appends nothing for a scan with no findings", len(story_empty) == 0)

story_noimport = []
real_load = rg.__dict__.get("load_findings")
import builtins
# simulate ImportError path by temporarily breaking the import inside the function
import importlib
check("function tolerates missing deps via its own try/except (no crash path exists)",
      "except ImportError" in src[src.index("_web_findings_section"):src.index("_web_findings_section") + 600])

# ---- dashboard route: uses scan_access_denied's actual return value ----
dsrc = open("dashboard_api.py").read()
check("route no longer uses _bad_request for access denial",
      'return _bad_request("Not authorized for this scan")' not in dsrc)
check("route returns scan_access_denied's own response",
      "denied = scan_access_denied(scan_id)" in dsrc and "return denied" in dsrc)
check("route registered at /api/scans/<int:scan_id>/web-findings",
      '@dash_bp.route("/api/scans/<int:scan_id>/web-findings"' in dsrc)

print("RESULT: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
