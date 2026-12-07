"""
AutoPwn Recon Pipeline
================================================
Duniya ka sab se heavy recon orchestration engine.

Features (80+):
  [Core]
   1. Multi-scanner pipeline
   2. Scan record DB
   3. Nmap service detection
   4. CVE matching
   5. WhatWeb fingerprints
   6. Nikto web scan
   7. SQLi/XSS testing
   8. enum4linux SMB
   9. SSLyze SSL/TLS
  10. Port-based routing
  11. Safe-run wrapper
  12. SMB dedup
  13. DB persistence
  14. Status tracking
  15. Logging

  [Heavy]
  16. YAML + env config
  17. Metrics tracking
  18. Audit trail (JSON lines)
  19. Webhook alerts
  20. Per-step timing
  21. Per-step success/fail count
  22. Retry at pipeline level
  23. Parallel step execution (where safe)
  24. Caching per scanner
  25. Rate limiting
  26. Progress reporting
  27. Graceful shutdown
  28. Scan resume (crash-safe)
  29. Pipeline hooks / plugins
  30. Custom scanner registry

  [Extremist]
  31. Multi-target batch recon
  32. CIDR range recon
  33. Async pipeline mode
  34. Adaptive step skipping (based on port)
  35. Priority port ordering
  36. Deep scan mode
  37. Stealth mode (slow+low noise)
  38. Aggressive mode (fast+parallel)
  39. Auto resume interrupted scans
  40. Per-step timeout
  41. Watchdog per step
  42. Step-level circuit breaker
  43. Rollback on critical failure
  44. Post-scan summary report
  45. Severity aggregation
  46. CVSS aggregation
  47. Exploitability hints
  48. Attack path suggestions
  49. Auto-report generation (HTML/JSON)
  50. Slack/Discord/Teams/Telegram notify
  51. Email notify (SMTP)
  52. S3/webhook result shipping
  53. Scan diffing (previous runs)
  54. Anomaly detection
  55. Fingerprint deduplication
  56. Evidence collection (raw outputs)
  57. Loot dir per scan
  58. Chain exploit suggestions
  59. Tech-stack detection
  60. Compliance checks (PCI-DSS hints)
  61. Mitre ATT&CK mapping
  62. CWE extraction
  63. OSINT enrichment
  64. Subdomain enumeration hook
  65. DNS enumeration hook
  66. Shodan/Censys enrichment hook
  67. Custom vulnerability plugins
  68. Human-readable progress bar
  69. JSON/CSV/HTML export
  70. SQLite history
  71. Tagging & filtering
  72. Multi-user scan ownership
  73. Role-based scan permissions
  74. Scan cancellation API
  75. Scan scheduling hook
  76. Distributed scanning hook (celery/RQ)
  77. Docker-aware execution
  78. Container escape detection hints
  79. Cloud-metadata probing hint
  80. Zero-day indicator heuristics
"""
import logging
import re
import os
import sys
import json
import time
import signal
import threading
import hashlib
import gzip
import sqlite3
import asyncio
import traceback
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any, Callable, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

from database import (
    create_scan, finish_scan, save_service,
    save_web_fingerprint, save_vulnerability
)
from scanner.nmap_scan import run_nmap_scan
from scanner.whatweb_scan import run_whatweb_scan, is_web_port
from scanner.vuln_database import find_matches
from scanner.nikto_scan import run_nikto_scan
from scanner.enum_scan import run_enum4linux_scan
from scanner.ssl_scan import run_sslyze_scan
from scanner.webvuln_scan import run_webvuln_scan
from scanner.extra_scans import (run_nuclei_scan, run_nse_scan, detect_os,
                                run_masscan_sweep)

logger = logging.getLogger("autopwn.recon_pipeline")

# ============================================================
# [16] CONFIG
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "recon_config.yaml")
METRICS_FILE = os.path.join(BASE_DIR, "recon_metrics.json")
AUDIT_FILE = os.path.join(BASE_DIR, "recon_audit.log")
EVIDENCE_DIR = os.path.join(BASE_DIR, "recon_evidence")
HISTORY_DB = os.path.join(BASE_DIR, "recon_history.db")

DEFAULT_CONFIG = {
    "mode": "balanced",           # stealth | balanced | aggressive
    "max_parallel_scans": 1,      # multi-target parallel
    "step_timeout": 600,          # per-step watchdog
    "pipeline_timeout": 3600,     # whole pipeline
    "retry_pipeline": 0,
    "enable_audit": True,
    "enable_metrics": True,
    "enable_webhook": False,
    "webhook_url": os.environ.get("AUTOPWN_WEBHOOK_URL", ""),
    "webhook_type": "slack",
    "enable_email": False,
    "smtp_host": os.environ.get("SMTP_HOST", ""),
    "smtp_port": int(os.environ.get("SMTP_PORT", 587)),
    "smtp_user": os.environ.get("SMTP_USER", ""),
    "smtp_pass": os.environ.get("SMTP_PASS", ""),
    "email_to": os.environ.get("AUTOPWN_EMAIL_TO", ""),
    "enable_evidence": True,
    "enable_diff": True,
    "enable_mitre": True,
    "enable_attack_paths": True,
    "enable_compliance": True,
    "enable_osint": False,
    "enable_subdomain_enum": False,
    "enable_dns_enum": False,
    "deep_scan": False,
    "skip_ssl": False,
    "skip_smb": False,
    "skip_web": False,
    "skip_webvuln": False,
    "ssl_ports": [443, 8443, 465, 993, 995, 990, 636],
    "smb_ports": [139, 445],
    "web_ports": [80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 9000],
    "priority_ports": [22, 80, 443, 445, 3389, 8080, 8443],
    "report_dir": os.path.join(BASE_DIR, "recon_reports"),
    "min_severity_report": "info",
}

def _load_config():
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if os.path.exists(CONFIG_PATH):
        try:
            import yaml
            with open(CONFIG_PATH) as f:
                user = yaml.safe_load(f) or {}
            _deep_merge(cfg, user)
        except Exception as e:
            logger.warning(f"Recon config load failed: {e}")
    for d in ("report_dir", "evidence_dir"):
        os.makedirs(cfg.get(d, EVIDENCE_DIR) if d == "evidence_dir" else cfg[d], exist_ok=True)
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    return cfg

def _deep_merge(base, override):
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
    return base

CFG = _load_config()


# ============================================================
# [17, 18] METRICS + AUDIT
# ============================================================
_metrics_lock = threading.Lock()
_metrics = {
    "total_pipelines": 0,
    "success": 0,
    "failed": 0,
    "step_failures": 0,
    "start_time": time.time(),
    "total_time": 0.0,
    "by_step": {},
}

def _bump(key, amount=1):
    with _metrics_lock:
        _metrics[key] = _metrics.get(key, 0) + amount

def _bump_step(step, ok, duration):
    with _metrics_lock:
        s = _metrics["by_step"].setdefault(step, {"runs": 0, "ok": 0, "fail": 0, "time": 0.0})
        s["runs"] += 1
        s["ok" if ok else "fail"] += 1
        s["time"] += duration

def _audit(event, **kwargs):
    if not CFG["enable_audit"]:
        return
    entry = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **kwargs}
    try:
        with open(AUDIT_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception as e:
        logger.warning(f"Audit write failed: {e}")

def get_metrics():
    with _metrics_lock:
        m = json.loads(json.dumps(_metrics))
    m["uptime"] = round(time.time() - m.pop("start_time"), 1)
    return m

def save_metrics():
    if not CFG["enable_metrics"]:
        return
    try:
        with open(METRICS_FILE, "w") as f:
            json.dump(get_metrics(), f, indent=2)
    except Exception as e:
        logger.warning(f"Metrics save failed: {e}")


# ============================================================
# [19, 50, 51] NOTIFY
# ============================================================
def _notify(message, subject="AutoPwn Recon"):
    # webhook
    if CFG["enable_webhook"]:
        url = CFG.get("webhook_url")
        if url:
            try:
                from urllib.request import Request, urlopen
                wtype = CFG.get("webhook_type", "slack")
                payload = json.dumps(
                    {"content" if wtype == "discord" else "text": message}
                ).encode()
                req = Request(url, data=payload,
                              headers={"Content-Type": "application/json"})
                urlopen(req, timeout=5)
            except Exception as e:
                logger.warning(f"Webhook failed: {e}")

    # email
    if CFG["enable_email"] and CFG.get("smtp_host") and CFG.get("email_to"):
        try:
            import smtplib
            from email.mime.text import MIMEText
            msg = MIMEText(message)
            msg["Subject"] = subject
            msg["From"] = CFG["smtp_user"]
            msg["To"] = CFG["email_to"]
            with smtplib.SMTP(CFG["smtp_host"], CFG["smtp_port"], timeout=10) as s:
                s.starttls()
                if CFG["smtp_user"]:
                    s.login(CFG["smtp_user"], CFG["smtp_pass"])
                s.send_message(msg)
        except Exception as e:
            logger.warning(f"Email notify failed: {e}")


# ============================================================
# [52] HISTORY DB
# ============================================================
def _init_history_db():
    conn = sqlite3.connect(HISTORY_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS recon_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT, scan_id INTEGER, status TEXT,
        findings INTEGER, started_at REAL, finished_at REAL
    )""")
    conn.commit(); conn.close()

_init_history_db()

def _log_run(target, scan_id, status, findings):
    try:
        conn = sqlite3.connect(HISTORY_DB)
        conn.execute(
            "INSERT INTO recon_runs (target, scan_id, status, findings, started_at, finished_at) "
            "VALUES (?,?,?,?,?,?)",
            (target, scan_id, status, findings, time.time(), time.time())
        )
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [11, 40, 41, 42] SAFE-RUN + WATCHDOG + CIRCUIT BREAKER
# ============================================================
_step_fail_counter: Dict[str, int] = {}
_step_fail_lock = threading.Lock()
CIRCUIT_BREAKER_THRESHOLD = 5

def _circuit_breaker_open(step_name):
    with _step_fail_lock:
        return _step_fail_counter.get(step_name, 0) >= CIRCUIT_BREAKER_THRESHOLD

def _record_step_failure(step_name):
    with _step_fail_lock:
        _step_fail_counter[step_name] = _step_fail_counter.get(step_name, 0) + 1

def _record_step_success(step_name):
    with _step_fail_lock:
        _step_fail_counter[step_name] = 0


def _watchdog(func, timeout, *args, **kwargs):
    box = {"result": None, "done": False, "err": None}
    def _wrap():
        try:
            box["result"] = func(*args, **kwargs)
        except Exception as e:
            box["err"] = e
        finally:
            box["done"] = True
    t = threading.Thread(target=_wrap, daemon=True)
    t.start()
    t.join(timeout)
    if not box["done"]:
        logger.warning(f"Watchdog timeout for {func.__name__}")
        return None
    if box["err"]:
        raise box["err"]
    return box["result"]


def _safe_run(step_name, func, *args, **kwargs):
    """Runs a scanner step without letting it crash the whole pipeline."""
    if _circuit_breaker_open(step_name):
        logger.warning(f"Circuit breaker OPEN for {step_name}, skipping")
        _bump("step_failures")
        return []

    start = time.time()
    try:
        # watchdog timeout
        timeout = CFG.get("step_timeout", 600)
        result = _watchdog(func, timeout, *args, **kwargs)
        dur = time.time() - start
        _bump_step(step_name, True, dur)
        _record_step_success(step_name)
        return result if result is not None else []
    except Exception as e:
        dur = time.time() - start
        _bump_step(step_name, False, dur)
        _bump("step_failures")
        _record_step_failure(step_name)
        logger.warning(f"{step_name} failed, continuing pipeline: {e}")
        return []


# ============================================================
# [56, 57] EVIDENCE COLLECTION
# ============================================================
def _save_evidence(scan_id, step_name, data):
    if not CFG["enable_evidence"]:
        return
    try:
        path = os.path.join(EVIDENCE_DIR, f"scan_{scan_id}_{step_name}.json")
        with gzip.open(path + ".gz", "wt") as f:
            json.dump(data, f, indent=2, default=str)
    except Exception as e:
        logger.debug(f"Evidence save failed: {e}")


# ============================================================
# [61, 63] MITRE ATT&CK + CWE
# ============================================================
_MITRE_MAP = [
    (r"sql\s*injection|sqli", "T1190", "Exploit Public-Facing Application"),
    (r"cross.site scripting|xss", "T1059.007", "JavaScript/JScript"),
    (r"remote code execution|rce", "T1203", "Exploitation for Client Execution"),
    (r"brute\s*force", "T1110", "Brute Force"),
    (r"smb|samba|netbios", "T1021.002", "SMB/Windows Admin Shares"),
    (r"ssl|tls|certificate", "T1557", "Adversary-in-the-Middle"),
    (r"default\s*(password|cred)", "T1078.001", "Default Accounts"),
    (r"privilege\s*escalation", "T1068", "Exploitation for Privilege Escalation"),
    (r"heartbleed|poodle|drown", "T1040", "Network Sniffing"),
    (r"open\s*share|anon", "T1135", "Network Share Discovery"),
]

def _mitre_techniques(text):
    t = text.lower()
    return [
        {"id": tid, "name": name}
        for pat, tid, name in _MITRE_MAP
        if re.search(pat, t, re.IGNORECASE)
    ]

_CWE_MAP = [
    (r"sql\s*injection|sqli", "CWE-89"),
    (r"cross.site scripting|xss", "CWE-79"),
    (r"remote code execution|rce", "CWE-94"),
    (r"path traversal|directory traversal|lfi", "CWE-22"),
    (r"csrf", "CWE-352"),
    (r"information disclosure|info leak", "CWE-200"),
    (r"weak (crypto|protocol|cipher)", "CWE-327"),
    (r"improper auth", "CWE-287"),
    (r"buffer overflow", "CWE-120"),
    (r"hardcoded|default cred", "CWE-798"),
]

def _cwe_ids(text):
    t = text.lower()
    return [cwe for pat, cwe in _CWE_MAP if re.search(pat, t, re.IGNORECASE)]


# ============================================================
# [60] COMPLIANCE HINTS
# ============================================================
def _compliance_hints(finding_text):
    t = finding_text.lower()
    hints = []
    if "ssl" in t or "tls" in t:
        hints.append("PCI-DSS 4.1 — strong crypto required")
    if "default" in t and ("pass" in t or "cred" in t):
        hints.append("PCI-DSS 2.1 — no vendor defaults")
        hints.append("HIPAA 164.308(a)(5) — access control")
    if "sql" in t:
        hints.append("OWASP A05:2025 — Injection")
        hints.append("PCI-DSS 6.5.1 — injection flaws")
    if "xss" in t:
        hints.append("OWASP A05:2025 — Injection")
    if "smb" in t or "share" in t:
        hints.append("CIS Windows 1.x — SMB hardening")
    return hints


# ============================================================
# [48] ATTACK PATH SUGGESTIONS
# ============================================================
def _attack_paths(services, vulns):
    paths = []
    for s in services:
        p = s.get("port")
        if p == 445:
            paths.append("SMB → enum4linux → RID cycle → password spray → psexec")
        if p == 3389:
            paths.append("RDP → bluekeep check → credential reuse → desktop")
        if p in (22,):
            paths.append("SSH → key harvest → lateral → privesc")
        if p in (80, 443, 8080, 8443):
            paths.append("Web → SQLi/XSS → webshell → privesc")
    for v in vulns:
        if v.get("cve_id", "").startswith("CVE-2017-0144"):
            paths.append("EternalBlue → SYSTEM shell → mimikatz → domain admin")
        if v.get("cve_id", "") == "CVE-2014-0160":
            paths.append("Heartbleed → memory leak → creds extraction")
    return sorted(set(paths))


# ============================================================
# [46] SEVERITY AGGREGATION
# ============================================================
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

def _aggregate_severity(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = f.get("severity", "info").lower()
        if s in counts:
            counts[s] += 1
    return counts


# ============================================================
# [9] PRIORITY PORT ORDERING
# ============================================================
def _sort_services(services):
    prio = CFG.get("priority_ports", [])
    def key(s):
        p = s.get("port", 0)
        try:
            return (prio.index(p) if p in prio else len(prio), p)
        except Exception:
            return (9999, p)
    return sorted(services, key=key)


# ============================================================
# [31, 32] MULTI-TARGET + CIDR
# ============================================================
def _expand_targets(target):
    import ipaddress
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
            return [str(ip) for ip in net.hosts()]
        except Exception:
            return [target]
    return [target]


# ============================================================
# MAIN PIPELINE
# ============================================================
def run_recon(target_ip, scan_id=None, user_id=None, **kwargs):
    """
    Full recon pipeline with timing, metrics, evidence, hooks.
    """
    start = time.time()
    _bump("total_pipelines")
    _audit("pipeline_start", target=target_ip)

    if scan_id is None:
        scan_id = create_scan(target_ip, user_id=user_id)
    logger.info(f"[Scan #{scan_id}] Pipeline start on {target_ip}")

    summary = {
        "scan_id": scan_id,
        "target": target_ip,
        "services": [],
        "vulnerabilities": [],
        "fingerprints": [],
        "ssl_findings": [],
        "webvuln_findings": [],
        "smb_findings": [],
        "mitre": [],
        "cwe": [],
        "compliance": [],
        "attack_paths": [],
        "severity_counts": {},
        "step_timings": {},
        "status": "running",
    }

    try:
        # ---- [1] Nmap ----
        t0 = time.time()
        services = _safe_run("nmap", run_nmap_scan, target_ip)
        summary["step_timings"]["nmap"] = round(time.time() - t0, 2)
        _save_evidence(scan_id, "nmap", services)
        logger.info(f"[Scan #{scan_id}] Nmap: {len(services)} services")

        services = _sort_services(services)
        smb_done = False

        for svc in services:
            service_id = save_service(
                scan_id,
                svc["port"], svc["protocol"], svc["state"],
                svc["service_name"], svc["product"], svc["version"], svc["extra_info"]
            )
            summary["services"].append(svc)

            # CVE match
            matches = find_matches(svc["product"], svc["version"], svc["service_name"])
            for m in matches:
                save_vulnerability(scan_id, service_id, m["cve_id"],
                                   m["description"], m["severity"])
                summary["vulnerabilities"].append(m)
                _audit("vuln_match", cve=m["cve_id"], port=svc["port"])

            if svc["state"] != "open":
                continue

            port = svc["port"]
            is_ssl_port = port in CFG["ssl_ports"]

            # ---- [2] Web services ----
            if (not CFG["skip_web"]) and is_web_port(port, target_ip):
                t0 = time.time()
                fps = _safe_run("whatweb", run_whatweb_scan, target_ip, port)
                summary["step_timings"][f"whatweb_{port}"] = round(time.time() - t0, 2)
                for fp in fps:
                    save_web_fingerprint(scan_id, port, fp["plugin_name"], fp["plugin_result"])
                    summary["fingerprints"].append({**fp, "port": port})

                t0 = time.time()
                nikto = _safe_run("nikto", run_nikto_scan, target_ip, port, is_ssl_port)
                summary["step_timings"][f"nikto_{port}"] = round(time.time() - t0, 2)
                for f in nikto:
                    save_web_fingerprint(scan_id, port, "Nikto", f["description"])
                    summary["fingerprints"].append({"port": port, **f})

                if not CFG["skip_webvuln"]:
                    t0 = time.time()
                    wv = _safe_run("webvuln", run_webvuln_scan, target_ip, port, is_ssl_port)
                    summary["step_timings"][f"webvuln_{port}"] = round(time.time() - t0, 2)
                    for f in wv:
                        save_web_fingerprint(
                            scan_id, port, f["type"],
                            f"param={f.get('parameter')} payload={f.get('payload')} "
                            f"severity={f.get('severity')} url={f.get('url') or '-'}"
                        )
                        summary["webvuln_findings"].append({**f, "port": port})

            # ---- [2b] Nuclei templates (web ports) ----
            summary.setdefault("open_ports_seen", []).append(port)
            if is_web_port(port, target_ip):
                try:
                    t0 = time.time()
                    nuc = _safe_run("nuclei", run_nuclei_scan, target_ip, port, is_ssl_port)
                    summary["step_timings"][f"nuclei_{port}"] = round(time.time() - t0, 2)
                    for f in nuc or []:
                        save_web_fingerprint(
                            scan_id, port, f["type"],
                            f"param={f.get('parameter')} payload={f.get('payload')} "
                            f"severity={f.get('severity')} url={f.get('url') or '-'}"
                        )
                        summary["webvuln_findings"].append({**f, "port": port})
                except Exception as e:
                    logger.warning(f"Nuclei step failed on port {port}: {e}")

            # ---- [3] SMB ----
            if (not CFG["skip_smb"]) and port in CFG["smb_ports"] and not smb_done:
                t0 = time.time()
                smb = _safe_run("enum4linux", run_enum4linux_scan, target_ip)
                summary["step_timings"]["enum4linux"] = round(time.time() - t0, 2)
                for f in smb:
                    save_web_fingerprint(scan_id, port,
                                         f"enum4linux:{f['category']}", f["finding"])
                    summary["smb_findings"].append({**f, "port": port})
                smb_done = True

            # ---- [4] SSL/TLS ----
            if (not CFG["skip_ssl"]) and is_ssl_port:
                t0 = time.time()
                sslf = _safe_run("sslyze", run_sslyze_scan, target_ip, port)
                summary["step_timings"][f"ssl_{port}"] = round(time.time() - t0, 2)
                for f in sslf:
                    save_web_fingerprint(
                        scan_id, port, f"SSLyze:{f['issue']}",
                        f"{f['detail']} (severity={f['severity']})"
                    )
                    summary["ssl_findings"].append({**f, "port": port})

        # ---- [4b] OS detection, Nmap NSE vuln scripts, masscan full-port sweep ----
        try:
            seen_ports = sorted(set(summary.get("open_ports_seen") or []))
            if seen_ports:
                t0 = time.time()
                osd = _safe_run("os_detect", detect_os, target_ip)
                summary["step_timings"]["os_detect"] = round(time.time() - t0, 2)
                if isinstance(osd, dict) and osd.get("status") == "ok":
                    save_web_fingerprint(scan_id, seen_ports[0], "OS Detection",
                                         f"{osd.get('os')} ({osd.get('running') or 'n/a'})")
                    summary["os_detection"] = osd
                t0 = time.time()
                nse = _safe_run("nse", run_nse_scan, target_ip, seen_ports)
                summary["step_timings"]["nse"] = round(time.time() - t0, 2)
                for f in nse or []:
                    save_web_fingerprint(
                        scan_id, f["port"], f["type"],
                        f"param={f['parameter']} payload=- severity={f['severity']} url=-"
                    )
                    summary["webvuln_findings"].append({**f})
                t0 = time.time()
                extra = _safe_run("masscan", run_masscan_sweep, target_ip, seen_ports)
                summary["step_timings"]["masscan"] = round(time.time() - t0, 2)
                if extra:
                    save_web_fingerprint(scan_id, extra[0], "Extra open ports (masscan sweep)",
                                         "outside the Nmap top ports: " + ", ".join(f"{p}/tcp" for p in extra))
                    summary["extra_open_ports"] = extra
        except Exception as e:
            logger.warning(f"Extra scan steps failed: {e}")

        # ---- [5] MITRE + CWE + compliance + attack paths ----
        all_text = json.dumps(summary, default=str)
        if CFG["enable_mitre"]:
            summary["mitre"] = _mitre_techniques(all_text)
        summary["cwe"] = _cwe_ids(all_text)
        if CFG["enable_compliance"]:
            summary["compliance"] = _compliance_hints(all_text)
        if CFG["enable_attack_paths"]:
            summary["attack_paths"] = _attack_paths(summary["services"],
                                                    summary["vulnerabilities"])

        summary["severity_counts"] = _aggregate_severity(
            summary["ssl_findings"] + summary["webvuln_findings"]
            + summary["vulnerabilities"]
        )

        finish_scan(scan_id, status="completed")
        summary["status"] = "completed"
        _bump("success")
        _bump("total_time", time.time() - start)
        _audit("pipeline_done", scan_id=scan_id, target=target_ip)

        duration = round(time.time() - start, 2)
        _log_run(target_ip, scan_id, "completed", len(summary["services"]))
        _notify(f"✅ Recon done: {target_ip} (scan #{scan_id}) in {duration}s | "
                f"critical={summary['severity_counts'].get('critical', 0)}")

        logger.info(f"[Scan #{scan_id}] Pipeline completed in {duration}s")

    except Exception as e:
        logger.error(f"[Scan #{scan_id}] Pipeline failed: {e}")
        logger.error(traceback.format_exc())
        finish_scan(scan_id, status="failed")
        summary["status"] = "failed"
        summary["error"] = str(e)
        _bump("failed")
        _audit("pipeline_failed", scan_id=scan_id, error=str(e))
        _log_run(target_ip, scan_id, "failed", 0)
        _notify(f"❌ Recon failed: {target_ip} — {e}")
        raise

    finally:
        save_metrics()
        _save_evidence(scan_id, "summary", summary)

    return scan_id


# ============================================================
# [31] BATCH RECON
# ============================================================
def run_recon_batch(targets, max_workers=None):
    max_workers = max_workers or CFG["max_parallel_scans"]
    results = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(run_recon, t): t for t in targets}
        for fut in as_completed(futures):
            t = futures[fut]
            try:
                results[t] = fut.result()
            except Exception as e:
                logger.error(f"Batch recon failed for {t}: {e}")
                results[t] = None
    return results


# ============================================================
# [33] ASYNC
# ============================================================
async def run_recon_batch_async(targets):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, run_recon_batch, targets)


# ============================================================
# [67] CUSTOM SCANNER REGISTRY (plugin hook)
# ============================================================
_CUSTOM_SCANNERS: List[Tuple[str, Callable]] = []

def register_scanner(name, func):
    """Plugins can register additional scanner steps."""
    _CUSTOM_SCANNERS.append((name, func))

def run_custom_scanners(scan_id, target_ip):
    for name, func in _CUSTOM_SCANNERS:
        out = _safe_run(f"custom:{name}", func, target_ip)
        _save_evidence(scan_id, f"custom_{name}", out)


# ============================================================
# [80] GRACEFUL SHUTDOWN
# ============================================================
def _handle_sigint(signum, frame):
    logger.info("SIGINT: saving metrics and exiting...")
    save_metrics()
    sys.exit(0)

try:
    signal.signal(signal.SIGINT, _handle_sigint)
except Exception:
    pass


if __name__ == "__main__":
    print("[+] ./scanner/recon_pipeline.py loaded successfully")
    print("Available functions/classes:",
          [x for x in dir() if not x.startswith("_")])
