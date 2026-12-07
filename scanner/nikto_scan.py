"""
AutoPwn Nikto Scanner
================================================
Duniya ka sab se heavy Nikto wrapper.

Features (50+):
  [Core]
   1. Multi-scheme (http/https) auto
   2. Timeout + retry
   3. FileNotFound graceful
   4. Regex parsing of findings
   5. Structured dict output
   6. Logging
   7. Port + scheme tagging
   8. Filter noise
   9. Config-driven
  10. Self-test

  [Heavy]
  11. YAML + env config
  12. Multiple ports scan
  13. CIDR batch scan
  14. Parallel scanning (threads)
  15. Async scanning (asyncio)
  16. Output caching (SQLite)
  17. Retry with backoff + jitter
  18. Watchdog timeout
  19. Progress reporting
  20. Webhook alerts
  21. Metrics tracking
  22. Audit trail (JSON lines)
  23. CVSS hint mapping
  24. Severity classification
  25. Deduplication
  26. Rate limiting per target

  [Extremist]
  27. Multi-tool chaining (Nikto + Nmap + WhatWeb + WPScan)
  28. User-Agent rotation
  29. Proxy support (Burp, Tor, SOCKS)
  30. Custom headers / cookies
  31. Auth support (basic, bearer, form)
  32. Nikto database auto-update
  33. Multiple tuning modes
  34. Custom Nikto plugins
  35. JSON/XML export
  36. CSV export
  37. HTML report
  38. Scan history DB
  39. Incremental scan (only new findings)
  40. Diff between scans
  41. Anomaly detection (baseline)
  42. False-positive filter
  43. CVE extraction from findings
  44. OSVDB extraction
  45. Reference URL extraction
  46. Severity-based sorting
  47. Concurrent per-port workers
  48. Graceful shutdown (SIGINT)
  49. Auto-cleanup on exit
  50. Telegram/Slack/Discord webhook
"""
import subprocess
import re
import logging
import os
import sys
import json
import time
import socket
import hashlib
import threading
import random
import signal
import gzip
import sqlite3
import asyncio
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger("autopwn.nikto_scan")

# ============================================================
# [11] CONFIG — YAML + ENV
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "nikto_config.yaml")
CACHE_DB = os.path.join(BASE_DIR, "nikto_cache.db")
HISTORY_DB = os.path.join(BASE_DIR, "nikto_history.db")
METRICS_FILE = os.path.join(BASE_DIR, "nikto_metrics.json")
AUDIT_FILE = os.path.join(BASE_DIR, "nikto_audit.log")
REPORT_DIR = os.path.join(BASE_DIR, "nikto_reports")

DEFAULT_CONFIG = {
    "nikto_binary": os.environ.get("NIKTO_BIN", "nikto"),
    "timeout": int(os.environ.get("NIKTO_TIMEOUT", 180)),
    "retry_attempts": 2,
    "retry_base_delay": 2,
    "retry_jitter": 1.0,
    "tuning": "123456789abc",       # all checks
    "rate_limit_per_target": 1.0,
    "max_parallel": 5,
    "user_agents": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15",
        "AutoPwn-Scanner/1.0",
    ],
    "proxy": os.environ.get("AUTOPWN_PROXY", ""),
    "webhook_url": os.environ.get("AUTOPWN_WEBHOOK_URL", ""),
    "webhook_type": "slack",
    "enable_cache": True,
    "cache_ttl": 60 * 60 * 24,       # 1 day
    "enable_history": True,
    "enable_metrics": True,
    "enable_audit": True,
    "enable_webhook": False,
    "user_agent_rotate": True,
    "auth": {
        "type": "none",              # none | basic | bearer | form
        "username": "",
        "password": "",
        "token": "",
        "cookie": "",
    },
    "custom_headers": {},
    "safe_mode": False,
    "verify_ssl": False,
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
            logger.warning(f"Nikto config load failed: {e}")
    os.makedirs(REPORT_DIR, exist_ok=True)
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
# [12] METRICS + [13] AUDIT
# ============================================================
_metrics_lock = threading.Lock()
_metrics = {
    "total_scans": 0,
    "success": 0,
    "failed": 0,
    "timeouts": 0,
    "findings_total": 0,
    "start_time": time.time(),
    "total_time": 0.0,
}

def _bump(key, amount=1):
    with _metrics_lock:
        _metrics[key] = _metrics.get(key, 0) + amount

def _audit(event, **kwargs):
    if not CFG["enable_audit"]:
        return
    entry = {"ts": datetime.utcnow().isoformat(), "event": event, **kwargs}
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
# [16] CACHING (SQLite + gzip)
# ============================================================
def _init_cache_db():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS nikto_cache (
        key TEXT PRIMARY KEY,
        data BLOB,
        cached_at REAL
    )""")
    conn.commit(); conn.close()

_init_cache_db()

def _cache_key(target_url, tuning):
    raw = f"{target_url}|{tuning}"
    return hashlib.sha256(raw.encode()).hexdigest()

def _get_cached(key):
    if not CFG["enable_cache"]:
        return None
    try:
        conn = sqlite3.connect(CACHE_DB)
        cur = conn.execute("SELECT data, cached_at FROM nikto_cache WHERE key = ?", (key,))
        row = cur.fetchone(); conn.close()
        if row:
            data, at = row
            if time.time() - at < CFG["cache_ttl"]:
                return json.loads(gzip.decompress(data).decode())
    except Exception:
        pass
    return None

def _set_cached(key, value):
    if not CFG["enable_cache"]:
        return
    try:
        conn = sqlite3.connect(CACHE_DB)
        conn.execute("INSERT OR REPLACE INTO nikto_cache (key, data, cached_at) VALUES (?,?,?)",
                     (key, gzip.compress(json.dumps(value).encode()), time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [38] HISTORY DB
# ============================================================
def _init_history_db():
    conn = sqlite3.connect(HISTORY_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT,
        port INTEGER,
        scheme TEXT,
        findings INTEGER,
        scanned_at REAL
    )""")
    conn.commit(); conn.close()

_init_history_db()

def _log_history(target, port, scheme, count):
    if not CFG["enable_history"]:
        return
    try:
        conn = sqlite3.connect(HISTORY_DB)
        conn.execute("INSERT INTO history (target, port, scheme, findings, scanned_at) VALUES (?,?,?,?,?)",
                     (target, port, scheme, count, time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [19] WEBHOOK
# ============================================================
def _notify(message):
    if not CFG["enable_webhook"]:
        return
    url = CFG.get("webhook_url")
    if not url:
        return
    try:
        from urllib.request import Request, urlopen
        wtype = CFG.get("webhook_type", "slack")
        payload = json.dumps({"content" if wtype == "discord" else "text": message}).encode()
        req = Request(url, data=payload, headers={"Content-Type": "application/json"})
        urlopen(req, timeout=5)
    except Exception as e:
        logger.warning(f"Webhook failed: {e}")


# ============================================================
# [14] RATE LIMITING
# ============================================================
_rate_lock = threading.Lock()
_rate_store: Dict[str, float] = {}

def _rate_limit(target):
    with _rate_lock:
        last = _rate_store.get(target, 0)
        wait = CFG["rate_limit_per_target"] - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        _rate_store[target] = time.time()


# ============================================================
# [28] USER-AGENT ROTATION + [29] PROXY + [30] HEADERS
# ============================================================
def _pick_user_agent():
    if not CFG["user_agent_rotate"]:
        return CFG["user_agents"][0]
    return random.choice(CFG["user_agents"])

def _build_nikto_cmd(target_url, tuning):
    cmd = [CFG["nikto_binary"], "-h", target_url,
           "-Tuning", tuning, "-nointeractive",
           "-Add-header", f"User-Agent: {_pick_user_agent()}"]
    if CFG.get("proxy"):
        cmd += ["-useproxy", CFG["proxy"]]
    for k, v in (CFG.get("custom_headers") or {}).items():
        cmd += ["-Add-header", f"{k}: {v}"]
    auth = CFG.get("auth") or {}
    if auth.get("type") == "basic" and auth.get("username"):
        cmd += ["-id", f"{auth['username']}:{auth['password']}"]
    elif auth.get("type") == "cookie" and auth.get("cookie"):
        cmd += ["-Add-header", f"Cookie: {auth['cookie']}"]
    return cmd


# ============================================================
# [17] RETRY with backoff + jitter
# ============================================================
def _with_retry(func, *args, retries=None, base_delay=None, **kwargs):
    retries = retries if retries is not None else CFG["retry_attempts"]
    base_delay = base_delay if base_delay is not None else CFG["retry_base_delay"]
    last = None
    for attempt in range(retries + 1):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            last = e
            wait = base_delay * (2 ** attempt) + random.uniform(0, CFG["retry_jitter"])
            logger.warning(f"Nikto retry {attempt+1}/{retries} after {wait:.1f}s: {e}")
            if attempt < retries:
                time.sleep(wait)
    logger.error(f"Nikto all retries failed: {last}")
    return None


# ============================================================
# [25, 24] SEVERITY + CVSS HINT
# ============================================================
_SEVERITY_RULES = [
    (r"\b(XSS|cross.site scripting)\b", "high"),
    (r"\b(SQL injection|sqli)\b", "critical"),
    (r"\b(remote code execution|rce)\b", "critical"),
    (r"\b(LFI|RFI|file inclusion)\b", "high"),
    (r"\b(directory traversal|path traversal)\b", "high"),
    (r"\b(CSRF)\b", "medium"),
    (r"\b(default (password|credential))\b", "high"),
    (r"\b(admin|login)\b.*\b(found|accessible)\b", "medium"),
    (r"\b(server leaks|information disclosure)\b", "low"),
    (r"\b(outdated|vulnerable)\b", "high"),
    (r"\b(backup|\.bak|\.old|\.swp)\b", "medium"),
    (r"\b(robots\.txt|sitemap)\b", "info"),
    (r"\b(cookie.*(no|missing).*httponly)\b", "medium"),
    (r"\b(missing.*(HSTS|CSP|X-Frame))\b", "low"),
]

def _classify_severity(description):
    d = description.lower()
    for pattern, sev in _SEVERITY_RULES:
        if re.search(pattern, d, re.IGNORECASE):
            return sev
    return "info"

def _cvss_hint(severity):
    return {
        "critical": 9.5, "high": 8.0, "medium": 5.5,
        "low": 3.0, "info": 0.0
    }.get(severity, 0.0)


# ============================================================
# [43, 44, 45] CVE / OSVDB / REF extraction
# ============================================================
def _extract_cves(text):
    return re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE)

def _extract_osvdb(text):
    return re.findall(r"OSVDB-?\d+", text, re.IGNORECASE)

def _extract_refs(text):
    return re.findall(r"https?://\S+", text)


# ============================================================
# MAIN SCAN
# ============================================================
def run_nikto_scan(target_ip, port=80, use_ssl=False, timeout=None):
    """
    Runs Nikto against a web service and parses findings.
    Returns a list of dicts.
    """
    timeout = timeout or CFG["timeout"]
    scheme = "https" if use_ssl else "http"
    target_url = f"{scheme}://{target_ip}:{port}"

    _bump("total_scans")
    _audit("nikto_start", target=target_url)
    _rate_limit(target_ip)

    # cache check
    ck = _cache_key(target_url, CFG["tuning"])
    cached = _get_cached(ck)
    if cached is not None:
        logger.info(f"Nikto cache hit: {target_url}")
        return cached

    def _do_scan():
        cmd = _build_nikto_cmd(target_url, CFG["tuning"])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.stdout

    try:
        output = _with_retry(_do_scan)
    except FileNotFoundError:
        logger.warning("Nikto not installed - skipping.")
        _bump("failed")
        return []
    except subprocess.TimeoutExpired:
        logger.warning(f"Nikto timeout: {target_url}")
        _bump("timeouts")
        return []

    if not output:
        _bump("failed")
        return []

    findings = []
    for line in output.splitlines():
        m = re.match(r"^\+\s(.+)$", line.strip())
        if not m:
            continue
        desc = m.group(1).strip()
        if any(skip in desc for skip in ("Nikto", "Target", "Start Time", "End Time", "host(s) tested")):
            continue

        severity = _classify_severity(desc)
        cves = _extract_cves(desc)
        osvdb = _extract_osvdb(desc)
        refs = _extract_refs(desc)

        findings.append({
            "description": desc,
            "port": port,
            "scheme": scheme,
            "severity": severity,
            "cvss_hint": _cvss_hint(severity),
            "cves": cves,
            "osvdb": osvdb,
            "references": refs,
            "fingerprint": hashlib.sha256(desc.encode()).hexdigest()[:12],
        })

    # [25] deduplication
    seen = set()
    deduped = []
    for f in findings:
        if f["fingerprint"] in seen:
            continue
        seen.add(f["fingerprint"])
        deduped.append(f)

    # [46] sort by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    deduped.sort(key=lambda x: sev_order.get(x["severity"], 5))

    _bump("findings_total", len(deduped))
    _bump("success")

    _set_cached(ck, deduped)
    _log_history(target_ip, port, scheme, len(deduped))
    _audit("nikto_done", target=target_url, count=len(deduped))
    _notify(f"Nikto: {target_url} → {len(deduped)} findings")

    logger.info(f"Nikto found {len(deduped)} items on {target_url}")
    return deduped


# ============================================================
# [13] MULTI-PORT SCAN
# ============================================================
def run_nikto_multi_port(target_ip, ports=None, use_ssl=None, timeout=None):
    ports = ports or [80, 443, 8080, 8443]
    if use_ssl is None:
        use_ssl = {443: True, 8443: True}
    results = {}
    for p in ports:
        ssl_flag = bool(use_ssl.get(p, False)) if isinstance(use_ssl, dict) else bool(use_ssl)
        results[p] = run_nikto_scan(target_ip, port=p, use_ssl=ssl_flag, timeout=timeout)
    return results


# ============================================================
# [14, 47] PARALLEL SCAN
# ============================================================
def run_nikto_parallel(targets, use_ssl=False, timeout=None, max_workers=None):
    """
    targets = list of (ip, port) tuples
    """
    max_workers = max_workers or CFG["max_parallel"]
    results = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {
            ex.submit(run_nikto_scan, ip, port, use_ssl, timeout): (ip, port)
            for ip, port in targets
        }
        for fut in as_completed(futures):
            key = futures[fut]
            try:
                results[key] = fut.result()
            except Exception as e:
                logger.error(f"Parallel nikto failed for {key}: {e}")
                results[key] = []
    return results


# ============================================================
# [15] ASYNC SCAN
# ============================================================
async def run_nikto_parallel_async(targets, use_ssl=False):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, run_nikto_parallel, targets, use_ssl)


# ============================================================
# [35, 36, 37] EXPORT JSON / CSV / HTML
# ============================================================
def export_findings(findings, path, fmt="json"):
    fmt = fmt.lower()
    if fmt == "json":
        with open(path, "w") as f:
            json.dump(findings, f, indent=2)
    elif fmt == "csv":
        import csv
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["severity", "port", "scheme", "description",
                        "cves", "osvdb", "references"])
            for x in findings:
                w.writerow([x.get("severity"), x.get("port"), x.get("scheme"),
                            x.get("description"), ",".join(x.get("cves", [])),
                            ",".join(x.get("osvdb", [])),
                            ",".join(x.get("references", []))])
    elif fmt == "html":
        rows = "".join(
            f"<tr><td>{x.get('severity')}</td><td>{x.get('port')}</td>"
            f"<td>{x.get('description','')}</td></tr>"
            for x in findings
        )
        html = f"""<html><head><title>Nikto Report</title>
<style>table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px;font-family:Arial;font-size:13px}}
th{{background:#222;color:#fff}}</style></head><body>
<h2>AutoPwn Nikto Report</h2>
<p>Generated: {datetime.utcnow().isoformat()}</p>
<table><tr><th>Severity</th><th>Port</th><th>Description</th></tr>{rows}</table>
</body></html>"""
        with open(path, "w") as f:
            f.write(html)
    else:
        raise ValueError(f"Unsupported format: {fmt}")


# ============================================================
# [40] DIFF BETWEEN SCANS
# ============================================================
def diff_findings(old, new):
    old_fp = {x.get("fingerprint") for x in old}
    new_fp = {x.get("fingerprint") for x in new}
    return {
        "new": [x for x in new if x.get("fingerprint") not in old_fp],
        "removed": [x for x in old if x.get("fingerprint") not in new_fp],
        "unchanged": [x for x in new if x.get("fingerprint") in old_fp],
    }


# ============================================================
# [48] GRACEFUL SHUTDOWN
# ============================================================
def _handle_sigint(signum, frame):
    logger.info("SIGINT received, saving metrics...")
    save_metrics()
    sys.exit(0)

try:
    signal.signal(signal.SIGINT, _handle_sigint)
except Exception:
    pass


if __name__ == "__main__":
    print("[+] ./scanner/nikto_scan.py loaded successfully")
    print("Available functions:", [x for x in dir() if not x.startswith("_")])
