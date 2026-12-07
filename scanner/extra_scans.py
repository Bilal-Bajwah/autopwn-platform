"""extra_scans.py - optional scan steps that widen coverage beyond the web scanner.

* Nuclei: template-based checks against web ports (CVEs, misconfigurations, exposures).
* Nmap NSE: the "vuln and safe" script categories against every open port.
* OS detection (nmap -O) and a masscan full-port sweep. Both need raw sockets, so they run
  only when the process is root or the binary has the cap_net_raw capability.

Every function returns an empty or "skipped" result instead of raising, so a missing tool or
a missing privilege can never break a scan. Set AUTOPWN_SKIP_NUCLEI, AUTOPWN_SKIP_NSE,
AUTOPWN_SKIP_OS or AUTOPWN_SKIP_MASSCAN to 1 to switch a step off.
"""
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile

logger = logging.getLogger("autopwn.extra_scans")

SEVERITIES = ("critical", "high", "medium", "low", "info")
NUCLEI_SEVERITIES = "low,medium,high,critical"
NUCLEI_EXCLUDE_TAGS = "dos,fuzz,intrusive,bruteforce"


def _skipped(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _norm_sev(value):
    value = str(value or "").strip().lower()
    return value if value in SEVERITIES else "info"


def _text(value):
    if isinstance(value, bytes):
        return value.decode(errors="ignore")
    return value or ""


def has_raw_socket_access(binary):
    """True if `binary` exists and we are root or it carries the cap_net_raw capability."""
    path = shutil.which(binary)
    if not path:
        return False
    if os.geteuid() == 0:
        return True
    getcap = shutil.which("getcap") or "/usr/sbin/getcap"
    try:
        out = subprocess.run([getcap, os.path.realpath(path)], capture_output=True,
                             text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "cap_net_raw" in out


# ------------------------------------------------------------------ Nuclei
def build_nuclei_cmd(url):
    return ["nuclei", "-u", url, "-jsonl", "-silent", "-nc", "-duc", "-ni",
            "-rl", "100", "-c", "25", "-timeout", "8", "-retries", "1",
            "-severity", NUCLEI_SEVERITIES, "-etags", NUCLEI_EXCLUDE_TAGS]


def parse_nuclei_jsonl(text):
    findings, seen = [], set()
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        info = d.get("info") or {}
        name = str(info.get("name") or d.get("template-id") or "").strip()
        if not name:
            continue
        tid = str(d.get("template-id") or "-").replace(" ", "_")
        url = str(d.get("matched-at") or d.get("host") or "-").replace(" ", "")
        if (tid, url) in seen:
            continue
        seen.add((tid, url))
        cves = (info.get("classification") or {}).get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        findings.append({"type": f"Nuclei: {name}", "parameter": tid, "payload": "-",
                         "severity": _norm_sev(info.get("severity")), "url": url,
                         "cves": sorted({str(c).upper() for c in cves}), "source": "nuclei"})
    return findings


def run_nuclei_scan(target_ip, port=80, use_ssl=False, timeout=None):
    """Runs Nuclei against one web port. Returns a list of finding dicts (may be empty)."""
    if _skipped("AUTOPWN_SKIP_NUCLEI"):
        return []
    try:
        timeout = int(timeout or os.environ.get("AUTOPWN_NUCLEI_TIMEOUT", "400"))
    except ValueError:
        timeout = 400
    if not shutil.which("nuclei"):
        logger.warning("Nuclei not installed - skipping.")
        return []
    url = f"{'https' if use_ssl else 'http'}://{target_ip}:{port}"
    try:
        proc = subprocess.run(build_nuclei_cmd(url), capture_output=True, text=True,
                              timeout=timeout)
        out = proc.stdout
        if proc.returncode != 0 and not out:
            logger.warning("Nuclei exited %s: %s", proc.returncode, str(proc.stderr)[-200:])
    except subprocess.TimeoutExpired as exc:
        logger.warning("Nuclei timeout on %s; keeping partial results.", url)
        out = _text(exc.stdout)
    except OSError as exc:
        logger.warning("Nuclei failed to start: %s", exc)
        return []
    return parse_nuclei_jsonl(out)


# --------------------------------------------------------------- Nmap NSE
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_VULNERS_RE = re.compile(r"(CVE-\d{4}-\d{4,7})\s+(\d+(?:\.\d+)?)", re.I)


def _score_to_severity(score):
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def parse_nse_results(host_data):
    """Turns python-nmap host data into finding dicts (only scripts that report a vulnerability)."""
    findings = []
    for proto in ("tcp", "udp"):
        for port, pdata in sorted((host_data.get(proto) or {}).items()):
            for sid, out in (pdata.get("script") or {}).items():
                text = str(out or "")
                up = text.upper()
                cves = sorted({c.upper() for c in _CVE_RE.findall(text)})
                severity = None
                if "LIKELY VULNERABLE" in up:
                    severity = "medium"
                elif re.search(r"(?<!NOT )VULNERABLE", up):
                    severity = "high"
                elif sid == "vulners":
                    scores = [float(s) for _, s in _VULNERS_RE.findall(text)]
                    if scores:
                        severity = _score_to_severity(max(scores))
                if severity is None:
                    continue
                findings.append({"type": f"NSE: {sid}", "parameter": f"{port}/{proto}",
                                 "payload": "-", "severity": severity, "url": "-",
                                 "cves": cves, "port": int(port), "source": "nse",
                                 "detail": text[:300]})
    return findings


def run_nse_scan(target_ip, ports, timeout=330):
    """Runs the 'vuln and safe' NSE scripts on the given open ports."""
    ports = sorted({int(p) for p in ports or []})
    if not ports or _skipped("AUTOPWN_SKIP_NSE"):
        return []
    try:
        import nmap
        scanner = nmap.PortScanner()
        args = (f'-sV -Pn -T4 --script "vuln and safe" --script-timeout 60s '
                f'--host-timeout {max(60, timeout - 30)}s -p {",".join(str(p) for p in ports)}')
        scanner.scan(hosts=target_ip, arguments=args, timeout=timeout)
        if target_ip not in scanner.all_hosts():
            return []
        return parse_nse_results(scanner[target_ip])
    except Exception as exc:
        logger.warning("NSE scan failed on %s: %s", target_ip, exc)
        return []


# ------------------------------------------------------- OS detection
_OS_DETAILS = re.compile(r"^OS details:\s*(.+)$", re.M)
_OS_GUESS = re.compile(r"^Aggressive OS guesses:\s*(.+)$", re.M)
_OS_RUNNING = re.compile(r"^Running(?: \(JUST GUESSING\))?:\s*(.+)$", re.M)


def parse_os_output(text):
    text = str(text or "")
    best = _OS_DETAILS.search(text) or _OS_GUESS.search(text)
    running = _OS_RUNNING.search(text)
    if not best and not running:
        return {"status": "unknown"}
    name = (best.group(1) if best else running.group(1)).strip()
    if best is not None and best.re is _OS_GUESS:
        name = ", ".join(name.split(", ")[:3])
    return {"status": "ok", "os": name[:200],
            "running": running.group(1).strip()[:120] if running else ""}


def detect_os(target_ip, timeout=120):
    """nmap -O. Needs root or cap_net_raw on nmap, otherwise returns status 'skipped'."""
    if _skipped("AUTOPWN_SKIP_OS"):
        return {"status": "skipped", "reason": "disabled"}
    if not has_raw_socket_access("nmap"):
        return {"status": "skipped", "reason": "needs root or cap_net_raw on nmap"}
    env = dict(os.environ, NMAP_PRIVILEGED="1")
    cmd = ["nmap", "-O", "--osscan-guess", "-Pn", "-n", "-T4", "--max-os-tries", "2", target_ip]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except (subprocess.TimeoutExpired, OSError):
        return {"status": "error"}
    return parse_os_output(proc.stdout)


# ------------------------------------------------------------ masscan
_MASSCAN_RE = re.compile(r"^open\s+tcp\s+(\d+)\s+", re.M)


def parse_masscan_list(text):
    return sorted({int(p) for p in _MASSCAN_RE.findall(str(text or ""))})


def run_masscan_sweep(target_ip, known_ports=(), ports="1-65535", rate=500, timeout=None):
    """Full TCP port sweep. Returns open ports that are not in known_ports (may be empty)."""
    if timeout is None:
        try:
            timeout = int(os.environ.get("AUTOPWN_MASSCAN_TIMEOUT", "180"))
        except ValueError:
            timeout = 180
    if _skipped("AUTOPWN_SKIP_MASSCAN") or not shutil.which("masscan"):
        return []
    if not has_raw_socket_access("masscan"):
        logger.info("masscan skipped: needs root or cap_net_raw")
        return []
    known = {int(p) for p in known_ports or []}
    fd, path = tempfile.mkstemp(suffix=".lst")
    os.close(fd)
    try:
        try:
            subprocess.run(["masscan", target_ip, "-p", ports, "--rate", str(rate),
                            "--wait", "3", "-oL", path],
                           capture_output=True, text=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError) as exc:
            logger.warning("masscan sweep ended early: %s", exc)
        try:
            found = parse_masscan_list(open(path, encoding="utf-8", errors="ignore").read())
        except OSError:
            found = []
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return [p for p in found if p not in known]
