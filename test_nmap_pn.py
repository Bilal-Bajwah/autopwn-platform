"""Offline checks: run_nmap_scan retries with -Pn when the host looks down (no real nmap)."""
import scanner.nmap_scan as ns

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond: passed += 1; print("  [PASS]", label)
    else:    failed += 1; print("  [FAIL]", label)

IP = "10.0.0.9"
CALLS = []
MODE = {"up_without_pn": False, "up_with_pn": True}

class FakeScanner:
    def __init__(self): self._hosts = []
    def scan(self, hosts=None, arguments=""):
        CALLS.append(arguments)
        with_pn = "-Pn" in arguments.split()
        up = MODE["up_with_pn"] if with_pn else MODE["up_without_pn"]
        self._hosts = [hosts] if up else []
    def all_hosts(self): return self._hosts

OPEN = {"port": 445, "protocol": "tcp", "state": "open", "service": "microsoft-ds",
        "product": "Windows", "version": ""}
CLOSED = {"port": 135, "protocol": "tcp", "state": "filtered", "service": "msrpc",
          "product": "", "version": ""}
orig_ps, orig_parse = ns.nmap.PortScanner, ns._parse_results
ns.nmap.PortScanner = FakeScanner
ns._parse_results = lambda sc, ip: [OPEN, CLOSED]
try:
    CALLS.clear(); MODE.update(up_without_pn=True, up_with_pn=True)
    r = ns.run_nmap_scan(IP, retry_degraded=False)
    check("host up: only one scan, no -Pn", len(CALLS) == 1 and "-Pn" not in CALLS[0])
    check("host up: results returned", len(r) == 2)

    CALLS.clear(); MODE.update(up_without_pn=False, up_with_pn=True)
    r = ns.run_nmap_scan(IP, retry_degraded=False)
    check("ping blocked: second scan uses -Pn", len(CALLS) == 2 and "-Pn" not in CALLS[0] and "-Pn" in CALLS[1])
    check("ping blocked: only open ports kept", r == [OPEN])
    check("ping blocked: same top-ports setting reused", "--top-ports 1000" in CALLS[1])

    CALLS.clear(); MODE.update(up_without_pn=False, up_with_pn=False)
    r = ns.run_nmap_scan(IP, retry_degraded=False)
    check("host really down: two scans then empty result", len(CALLS) == 2 and r == [])
finally:
    ns.nmap.PortScanner, ns._parse_results = orig_ps, orig_parse

print(f"RESULT: {passed} passed, {failed} failed")
