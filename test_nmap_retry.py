"""Nmap retry guard: a scan where most services are tcpwrapped is retried once."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import logging
import nmap
from scanner import nmap_scan as ns

logging.disable(logging.CRITICAL)  # retry warnings test output ko ganda na karein

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("     FAIL:", name)


class Host(dict):
    def all_protocols(self):
        return list(self.keys())


class FakeScanner:
    script = []
    calls = []

    def __init__(self):
        self._data = None
        self._ip = None

    def scan(self, hosts, arguments):
        FakeScanner.calls.append(arguments)
        self._ip = hosts
        step = FakeScanner.script.pop(0)
        if isinstance(step, Exception):
            raise step
        self._data = step

    def all_hosts(self):
        return [self._ip] if self._data else []

    def __getitem__(self, ip):
        h = Host()
        h["tcp"] = {p: {"state": "open", "name": v[0], "product": v[1],
                        "version": v[2], "extrainfo": ""} for p, v in self._data.items()}
        return h


def run(script, **kw):
    FakeScanner.script = list(script)
    FakeScanner.calls = []
    return ns.run_nmap_scan("10.0.0.5", **kw)


def names(results):
    return {r["port"]: r["service_name"] for r in results}


TW = ("tcpwrapped", "", "")
HEALTHY = {21: ("ftp", "vsftpd", "2.3.4"), 22: ("ssh", "OpenSSH", "4.7p1"),
           80: ("http", "Apache httpd", "2.2.8"), 3306: ("mysql", "MySQL", "5.0.51a")}
WRAPPED = {21: TW, 22: TW, 80: TW, 445: TW, 3306: TW}
PARTIAL = {21: ("ftp", "vsftpd", "2.3.4"), 22: ("ssh", "OpenSSH", "4.7p1"),
           80: TW, 445: TW, 3306: ("mysql", "MySQL", "5.0.51a")}

real_scanner, real_sleep = nmap.PortScanner, ns.time.sleep
nmap.PortScanner = FakeScanner
ns.time.sleep = lambda s: None
try:
    r = run([HEALTHY])
    check("healthy: one pass only", len(FakeScanner.calls) == 1 and len(r) == 4)
    check("first pass keeps original arguments",
          "-sV -T4 --top-ports 1000" in FakeScanner.calls[0])

    r = run([WRAPPED, PARTIAL])
    check("degraded: retried once", len(FakeScanner.calls) == 2)
    check("retry is polite and limited to open ports",
          "-T2" in FakeScanner.calls[1] and "-p 21,22,80,445,3306" in FakeScanner.calls[1])
    n = names(r)
    check("retry upgraded identified services",
          n[21] == "ftp" and n[22] == "ssh" and n[3306] == "mysql")
    check("all ports kept", len(r) == 5 and n[80] == "tcpwrapped")

    r = run([WRAPPED, WRAPPED])
    check("retry no better keeps all ports", len(r) == 5 and FakeScanner.calls.__len__() == 2)
    check("still unidentified stays honest", all(x["service_name"] == "tcpwrapped" for x in r))

    r = run([WRAPPED, nmap.PortScannerError("boom")])
    check("retry error keeps first result", len(r) == 5 and len(FakeScanner.calls) == 2)

    r = run([WRAPPED], retry_degraded=False)
    check("retry can be disabled", len(FakeScanner.calls) == 1 and len(r) == 5)

    r = run([{21: TW, 22: TW}])
    check("tiny scan not retried", len(FakeScanner.calls) == 1)

    r = run([{}, {}])
    check("host down returns empty after a -Pn retry", r == [] and len(FakeScanner.calls) == 2)

    try:
        run([nmap.PortScannerError("x")])
        check("first scan error raises", False)
    except RuntimeError:
        check("first scan error raises", True)

    r = run([WRAPPED, {**PARTIAL, 8180: ("http", "Apache Tomcat", "1.1")}])
    check("new port from retry is added", len(r) == 6 and names(r)[8180] == "http")

    first = {21: ("ftp", "vsftpd", "2.3.4"), 22: TW, 80: TW, 445: TW}
    second = {21: TW, 22: ("ssh", "OpenSSH", "4.7p1"), 80: TW, 445: TW}
    r = run([first, second])
    n = names(r)
    check("identified service never downgraded", n[21] == "ftp")
    check("merge upgrades other ports", n[22] == "ssh")

    r = run([{21: ("ftp", "v", "1"), 22: ("ssh", "o", "1"), 80: TW, 3306: TW}, WRAPPED])
    check("exactly half bad triggers retry", len(FakeScanner.calls) == 2)
    r = run([{21: ("ftp", "v", "1"), 22: ("ssh", "o", "1"), 80: ("http", "a", "1"), 3306: TW}])
    check("one bad of four not retried", len(FakeScanner.calls) == 1)
finally:
    nmap.PortScanner, ns.time.sleep = real_scanner, real_sleep

print(f"RESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
