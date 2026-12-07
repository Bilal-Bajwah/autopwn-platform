"""A scan whose service detection failed must not look like a clean result."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("     FAIL:", name)


import report_generator as rg
from reportlab.platypus import Table


def svc(name, product="N/A"):
    return {"service_name": name, "product": product, "version": "N/A"}


bad = [svc("tcpwrapped") for _ in range(19)]
q = rg._scan_quality(bad)
check("all tcpwrapped is degraded", q["degraded"] and q["bad"] == 19 and q["total"] == 19)
check("message tells to re-scan", "Re-scan" in q["message"])
good = [svc("ssh", "OpenSSH"), svc("http", "Apache httpd"), svc("ftp", "vsftpd"), svc("X11"), svc("login")]
check("healthy scan not degraded", not rg._scan_quality(good)["degraded"])
check("N/A product alone is not degraded",
      not rg._scan_quality([svc("X11"), svc("login"), svc("telnet"), svc("smtp")])["degraded"])
check("half bad is degraded",
      rg._scan_quality([svc("tcpwrapped")] * 3 + [svc("ssh", "OpenSSH")] * 3)["degraded"])
check("few bad is not degraded",
      not rg._scan_quality([svc("tcpwrapped"), svc("ssh", "OpenSSH"), svc("http", "Apache"), svc("ftp", "vsftpd")])["degraded"])
check("tiny scan is not judged", not rg._scan_quality([svc("tcpwrapped"), svc("tcpwrapped")])["degraded"])
check("empty and None are safe",
      not rg._scan_quality([])["degraded"] and rg._scan_quality(None)["total"] == 0)
check("unknown counts as bad", rg._scan_quality([svc("unknown")] * 4)["degraded"])
s = []
rg._scan_quality_warning(s, bad)
check("warning box added", len(s) == 2 and isinstance(s[0], Table))
s = []
rg._scan_quality_warning(s, good)
check("no box for a healthy scan", s == [])
import sqlite3
import chart_data as cd
_c = sqlite3.connect(":memory:")
_cur = _c.cursor()
_cur.execute("CREATE TABLE services (scan_id INTEGER, service_name TEXT)")
_cur.executemany("INSERT INTO services VALUES (?, ?)",
                 [(1, "tcpwrapped")] * 19
                 + [(2, n) for n in ("ssh", "http", "ftp", "telnet")]
                 + [(3, "tcpwrapped"), (3, "ssh"), (3, "http"), (3, "ftp")]
                 + [(4, "tcpwrapped"), (4, "tcpwrapped"), (4, "ssh"), (4, "http")])
check("trend: all tcpwrapped scan excluded", cd._scan_is_degraded(_cur, 1))
check("trend: healthy scan kept", not cd._scan_is_degraded(_cur, 2))
check("trend: one bad of four kept", not cd._scan_is_degraded(_cur, 3))
check("trend: half bad excluded", cd._scan_is_degraded(_cur, 4))
check("trend: scan without services kept", not cd._scan_is_degraded(_cur, 99))
_c.close()
print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
