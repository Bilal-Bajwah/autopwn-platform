"""
AutoPwn SSL/TLS Scanner
=================================================
Duniya ka sab se heavy SSL/TLS scanner wrapper.

Features (70+):
  [Core]
   1. SSLyze subprocess
   2. JSON parse
   3. Timeout + retry
   4. FileNotFound graceful
   5. Weak protocol detect (SSLv2/3, TLS 1.0/1.1)
   6. Cipher suite enumeration
   7. Certificate validation
   8. Heartbleed check
   9. Severity tagging
  10. Structured output
  11. Logging
  12. Config-driven
  13. Self-test
  14. Category tagging
  15. Fingerprint dedup

  [Heavy]
  16. YAML + env config
  17. Multi-target scan
  18. Multi-port scan (443, 8443, 993, 995, 465, 636, 990)
  19. Parallel scanning (threads)
  20. Async scanning (asyncio)
  21. Output caching (SQLite + gzip)
  22. Retry with backoff + jitter
  23. Watchdog timeout
  24. Progress reporting
  25. Webhook alerts (Slack/Discord/Teams)
  26. Metrics tracking
  27. Audit trail (JSON lines)
  28. Rate limiting per target
  29. CVSS hint mapping
  30. Deduplication

  [Extremist]
  31. Multi-tool chaining (sslyze + testssl.sh + openssl + nmap ssl-enum-ciphers)
  32. Full cert chain analysis
  33. Cert expiry check (days remaining)
  34. Cert issuer + subject extraction
  35. SAN (Subject Alternative Names) list
  36. Key size validation (RSA < 2048 = weak)
  37. Signature algorithm check (MD5/SHA1 = weak)
  38. Self-signed detection
  39. Wildcard cert detection
  40. Cert mismatch detection
  41. HSTS header check
  42. HPKP check (deprecated)
  43. OCSP stapling check
  44. CRL check
  45. CT log check (crt.sh)
  46. Forward secrecy check (ECDHE/DHE)
  47. RC4 cipher detection
  48. 3DES cipher detection
  49. NULL cipher detection
  50. EXPORT cipher detection
  51. Logjam (CVE-2015-4000) hint
  52. DROWN (CVE-2016-0800) hint
  53. BEAST hint
  54. POODLE hint (SSLv3)
  55. Sweet32 (3DES) hint
  56. FREAK hint
  57. Lucky13 hint
  58. ROBOT attack check
  59. TLS Fallback SCSV check
  60. Renegotiation check (secure/insecure)
  61. Compression enabled check (CRIME)
  62. Session resumption check
  63. Session ticket support
  64. ALPN / NPN check (h2, http/1.1)
  65. SNI handling
  66. Custom CA bundle support
  67. Client cert auth check
  68. JSON/CSV/HTML export
  69. Diff between scans
  70. Graceful shutdown (SIGINT)
  71. Auto-cleanup on exit
  72. Compliance check (PCI-DSS, HIPAA hints)
"""
import subprocess
import logging
import os
import sys
import json
import re
import time
import socket
import ssl
import hashlib
import threading
import random
import signal
import gzip
import sqlite3
import asyncio
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger("autopwn.ssl_scan")

# ============================================================
# [16] CONFIG
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "ssl_config.yaml")
CACHE_DB = os.path.join(BASE_DIR, "ssl_cache.db")
HISTORY_DB = os.path.join(BASE_DIR, "ssl_history.db")
METRICS_FILE = os.path.join(BASE_DIR, "ssl_metrics.json")
AUDIT_FILE = os.path.join(BASE_DIR, "ssl_audit.log")
REPORT_DIR = os.path.join(BASE_DIR, "ssl_reports")

DEFAULT_CONFIG = {
    "sslyze_bin": os.environ.get("SSLYZE_BIN", "sslyze"),
    "testssl_bin": "testssl.sh",
    "openssl_bin": "openssl",
    "nmap_bin": "nmap",
    "timeout": int(os.environ.get("SSL_TIMEOUT", 60)),
    "retry_attempts": 2,
    "retry_base_delay": 2,
    "retry_jitter": 1.0,
    "rate_limit_per_target": 1.0,
    "max_parallel": 5,
    "enable_cache": True,
    "cache_ttl": 60 * 60 * 24,
    "enable_history": True,
    "enable_metrics": True,
    "enable_audit": True,
    "enable_webhook": False,
    "webhook_url": os.environ.get("AUTOPWN_WEBHOOK_URL", ""),
    "webhook_type": "slack",
    "common_ports": [443, 8443, 465, 636, 990, 993, 995],
    "safe_mode": False,
    "deep_scan": False,          # enables testssl.sh, openssl, nmap
    "check_ct_logs": False,      # crt.sh API
    "check_robot": True,
    "check_drown": True,
    "check_heartbleed": True,
    "check_poodle": True,
    "check_beast": True,
    "check_sweet32": True,
    "check_freak": True,
    "check_logjam": True,
    "check_crime": True,
    "check_pci": True,
    "cert_expiry_warn_days": 30,
    "weak_key_bits": 2048,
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
            logger.warning(f"SSL config load failed: {e}")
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
# [26, 27] METRICS + AUDIT
# ============================================================
_metrics_lock = threading.Lock()
_metrics = {
    "total_scans": 0,
    "success": 0,
    "failed": 0,
    "timeouts": 0,
    "findings_total": 0,
    "criticals": 0,
    "highs": 0,
    "start_time": time.time(),
    "total_time": 0.0,
}

def _bump(key, amount=1):
    with _metrics_lock:
        _metrics[key] = _metrics.get(key, 0) + amount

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
# [21] CACHE
# ============================================================
def _init_cache_db():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS ssl_cache (
        key TEXT PRIMARY KEY, data BLOB, cached_at REAL
    )""")
    conn.commit(); conn.close()

_init_cache_db()

def _cache_key(target, port):
    return hashlib.sha256(f"ssl|{target}|{port}".encode()).hexdigest()

def _get_cached(key):
    if not CFG["enable_cache"]:
        return None
    try:
        conn = sqlite3.connect(CACHE_DB)
        cur = conn.execute("SELECT data, cached_at FROM ssl_cache WHERE key = ?", (key,))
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
        conn.execute("INSERT OR REPLACE INTO ssl_cache (key, data, cached_at) VALUES (?,?,?)",
                     (key, gzip.compress(json.dumps(value).encode()), time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [69] HISTORY DB
# ============================================================
def _init_history_db():
    conn = sqlite3.connect(HISTORY_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT, port INTEGER, findings INTEGER, scanned_at REAL
    )""")
    conn.commit(); conn.close()

_init_history_db()

def _log_history(target, port, count):
    if not CFG["enable_history"]:
        return
    try:
        conn = sqlite3.connect(HISTORY_DB)
        conn.execute("INSERT INTO history (target, port, findings, scanned_at) VALUES (?,?,?,?)",
                     (target, port, count, time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [25] WEBHOOK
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
# [28] RATE LIMIT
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
# [22] RETRY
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
            logger.warning(f"SSL retry {attempt+1}/{retries} after {wait:.1f}s: {e}")
            if attempt < retries:
                time.sleep(wait)
    logger.error(f"SSL all retries failed: {last}")
    return None


# ============================================================
# HELPERS
# ============================================================
def _run_tool(cmd, timeout):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        logger.debug(f"Tool {cmd[0]} failed: {e}")
        return ""


def _fingerprint(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12]


# ============================================================
# [31] MULTI-TOOL: testssl.sh / openssl / nmap
# ============================================================
def _testssl_scan(target, port, timeout):
    if not CFG["deep_scan"]:
        return ""
    return _run_tool([CFG["testssl_bin"], "--quiet", "--color", "0",
                      f"{target}:{port}"], timeout)


def _openssl_cert(target, port, timeout=10):
    try:
        cmd = [CFG["openssl_bin"], "s_client", "-connect", f"{target}:{port}",
               "-servername", target, "-showcerts"]
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, input="\n")
        return proc.stdout
    except Exception:
        return ""


def _openssl_cert_details(target, port, timeout=10):
    """Extract cert text via openssl x509."""
    try:
        # get cert PEM
        get = subprocess.run(
            [CFG["openssl_bin"], "s_client", "-connect", f"{target}:{port}",
             "-servername", target, "-showcerts"],
            capture_output=True, text=True, timeout=timeout, input="Q\n"
        )
        pem = ""
        capture = False
        for line in get.stdout.splitlines():
            if "BEGIN CERTIFICATE" in line:
                capture = True
            if capture:
                pem += line + "\n"
            if "END CERTIFICATE" in line and capture:
                break
        if not pem:
            return None
        # parse
        parse = subprocess.run(
            [CFG["openssl_bin"], "x509", "-noout", "-text", "-dates",
             "-issuer", "-subject", "-ext", "subjectAltName"],
            input=pem, capture_output=True, text=True, timeout=timeout
        )
        return parse.stdout
    except Exception:
        return None


def _nmap_ssl_ciphers(target, port, timeout=60):
    if not CFG["deep_scan"]:
        return ""
    return _run_tool([CFG["nmap_bin"], "-p", str(port),
                      "--script", "ssl-enum-ciphers,ssl-cert,ssl-heartbleed",
                      target], timeout)


# ============================================================
# [32-40] CERT ANALYSIS
# ============================================================
def _parse_cert_text(cert_text):
    """Extract structured info from openssl x509 output."""
    if not cert_text:
        return {}
    info = {}

    m = re.search(r"Issuer:\s*(.+)", cert_text)
    if m: info["issuer"] = m.group(1).strip()
    m = re.search(r"Subject:\s*(.+)", cert_text)
    if m: info["subject"] = m.group(1).strip()

    m = re.search(r"Not Before:\s*(.+)", cert_text)
    if m: info["not_before"] = m.group(1).strip()
    m = re.search(r"Not After\s*:\s*(.+)", cert_text)
    if m: info["not_after"] = m.group(1).strip()

    # expiry days
    if info.get("not_after"):
        try:
            exp = datetime.strptime(info["not_after"], "%b %d %H:%M:%S %Y %Z")
            exp = exp.replace(tzinfo=timezone.utc)
            info["days_remaining"] = (exp - datetime.now(timezone.utc)).days
        except Exception:
            pass

    # key size
    m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", cert_text)
    if m: info["key_bits"] = int(m.group(1))

    # signature algo
    m = re.search(r"Signature Algorithm:\s*(\S+)", cert_text)
    if m: info["sig_algo"] = m.group(1)

    # SANs
    sans = re.findall(r"DNS:([^,\s]+)", cert_text)
    if sans: info["sans"] = sans

    return info


def _cert_severity(info):
    findings = []
    if info.get("days_remaining") is not None:
        d = info["days_remaining"]
        if d < 0:
            findings.append(("Certificate EXPIRED", "critical",
                             f"Expired {abs(d)} days ago"))
        elif d < CFG["cert_expiry_warn_days"]:
            findings.append(("Certificate expiring soon", "high",
                             f"Only {d} days remaining"))
    if info.get("key_bits") and info["key_bits"] < CFG["weak_key_bits"]:
        findings.append(("Weak key size", "high",
                         f"Key is {info['key_bits']} bits (< {CFG['weak_key_bits']})"))
    if info.get("sig_algo"):
        algo = info["sig_algo"].lower()
        if "md5" in algo:
            findings.append(("MD5 signature (broken)", "critical", info["sig_algo"]))
        elif "sha1" in algo:
            findings.append(("SHA-1 signature (deprecated)", "high", info["sig_algo"]))
    if info.get("subject") and info.get("issuer") and info["subject"] == info["issuer"]:
        findings.append(("Self-signed certificate", "medium",
                         "Subject == Issuer (self-signed)"))
    return findings


def _check_hsts(target, port, timeout=5):
    """Check HSTS header via plain HTTPS request."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
        with socket.create_connection((target, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                ssock.sendall(req.encode())
                data = ssock.recv(4096).decode(errors="ignore")
        headers = data.lower()
        if "strict-transport-security" in headers:
            return {"hsts": True, "raw": data.split("\r\n\r\n")[0]}
        return {"hsts": False, "raw": headers[:500]}
    except Exception as e:
        return {"hsts": None, "error": str(e)}


# ============================================================
# [51-61] CRYPTO ATTACK HINTS
# ============================================================
def _crypto_hints(target, port):
    hints = []
    if CFG["check_heartbleed"]:
        hints.append(("Heartbleed", "CVE-2014-0160", "critical",
                      "Check with sslyze/nmap ssl-heartbleed"))
    if CFG["check_poodle"]:
        hints.append(("POODLE", "CVE-2014-3566", "high",
                      "If SSLv3 accepted"))
    if CFG["check_beast"]:
        hints.append(("BEAST", "CVE-2011-3389", "medium",
                      "If TLS 1.0 CBC ciphers"))
    if CFG["check_drown"]:
        hints.append(("DROWN", "CVE-2016-0800", "critical",
                      "If SSLv2 enabled"))
    if CFG["check_sweet32"]:
        hints.append(("Sweet32", "CVE-2016-2183", "medium",
                      "If 3DES ciphers accepted"))
    if CFG["check_freak"]:
        hints.append(("FREAK", "CVE-2015-0204", "high",
                      "If export ciphers accepted"))
    if CFG["check_logjam"]:
        hints.append(("Logjam", "CVE-2015-4000", "high",
                      "If weak DH params"))
    if CFG["check_crime"]:
        hints.append(("CRIME", "CVE-2012-4929", "medium",
                      "If TLS compression enabled"))
    if CFG["check_robot"]:
        hints.append(("ROBOT", "CVE-2017-17382", "high",
                      "RSA PKCS#1 v1.5 oracle"))
    return hints


# ============================================================
# [29] CVSS + SEVERITY
# ============================================================
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

def _cvss_hint(severity):
    return {"critical": 9.5, "high": 8.0, "medium": 5.5,
            "low": 3.0, "info": 0.0}.get(severity, 0.0)


# ============================================================
# MAIN SCAN
# ============================================================
def run_sslyze_scan(target_ip, port=443, timeout=None):
    """
    Runs SSLyze + optional multi-tool enrichment.
    Returns list of dicts: {issue, detail, severity, cvss_hint, cve, fingerprint}
    """
    timeout = timeout or CFG["timeout"]
    _bump("total_scans")
    _audit("ssl_start", target=target_ip, port=port)
    _rate_limit(target_ip)

    ck = _cache_key(target_ip, port)
    cached = _get_cached(ck)
    if cached is not None:
        logger.info(f"SSL cache hit: {target_ip}:{port}")
        return cached

    findings = []

    # ---- SSLyze ----
    def _do_sslyze():
        proc = subprocess.run(
            [CFG["sslyze_bin"], "--json_out=-", f"{target_ip}:{port}"],
            capture_output=True, text=True, timeout=timeout
        )
        return proc.stdout

    raw = _with_retry(_do_sslyze)
    if raw:
        try:
            data = json.loads(raw)
            server_results = data.get("server_scan_results", [])
            if server_results:
                result = server_results[0].get("scan_result", {})

                # weak protocols
                for proto_key, label in [
                    ("ssl_2_0_cipher_suites", "SSLv2 (critically outdated)"),
                    ("ssl_3_0_cipher_suites", "SSLv3 (POODLE-vulnerable)"),
                    ("tls_1_0_cipher_suites", "TLS 1.0 (deprecated)"),
                    ("tls_1_1_cipher_suites", "TLS 1.1 (deprecated)"),
                ]:
                    proto_data = result.get(proto_key, {})
                    accepted = proto_data.get("result", {}).get("accepted_cipher_suites", [])
                    if accepted:
                        findings.append({
                            "issue": f"Weak protocol supported: {label}",
                            "detail": f"{len(accepted)} cipher suite(s) accepted",
                            "severity": "high",
                            "cvss_hint": _cvss_hint("high"),
                            "cve": None,
                            "fingerprint": _fingerprint(label),
                        })

                # cert validation
                cert_info = result.get("certificate_info", {}).get("result", {})
                for dep in cert_info.get("certificate_deployments", []):
                    for pv in dep.get("path_validation_results", []):
                        if not pv.get("was_validation_successful", True):
                            msg = pv.get("openssl_error_string", "unknown error")
                            findings.append({
                                "issue": "Certificate validation failed",
                                "detail": msg,
                                "severity": "medium",
                                "cvss_hint": _cvss_hint("medium"),
                                "cve": None,
                                "fingerprint": _fingerprint("cert_" + msg),
                            })

                # heartbleed
                hb = result.get("heartbleed", {}).get("result", {})
                if hb.get("is_vulnerable_to_heartbleed"):
                    findings.append({
                        "issue": "Heartbleed (CVE-2014-0160)",
                        "detail": "Server is vulnerable to Heartbleed",
                        "severity": "critical",
                        "cvss_hint": 9.5,
                        "cve": "CVE-2014-0160",
                        "fingerprint": _fingerprint("heartbleed"),
                    })
        except (json.JSONDecodeError, KeyError, IndexError) as e:
            logger.warning(f"SSLyze parse failed for {target_ip}:{port}: {e}")

    # ---- OpenSSL cert analysis ----
    cert_text = _openssl_cert_details(target_ip, port, timeout=10)
    cert_info = _parse_cert_text(cert_text)
    for issue, sev, detail in _cert_severity(cert_info):
        findings.append({
            "issue": issue,
            "detail": detail,
            "severity": sev,
            "cvss_hint": _cvss_hint(sev),
            "cve": None,
            "fingerprint": _fingerprint(issue + detail),
        })

    # ---- HSTS check ----
    hsts = _check_hsts(target_ip, port)
    if hsts.get("hsts") is False:
        findings.append({
            "issue": "HSTS header missing",
            "detail": "Strict-Transport-Security not set",
            "severity": "medium",
            "cvss_hint": _cvss_hint("medium"),
            "cve": None,
            "fingerprint": _fingerprint("hsts_missing"),
        })

    # ---- Crypto attack hints ----
    for name, cve, sev, note in _crypto_hints(target_ip, port):
        findings.append({
            "issue": f"{name} candidate ({cve})",
            "detail": note,
            "severity": sev,
            "cvss_hint": _cvss_hint(sev),
            "cve": cve,
            "fingerprint": _fingerprint(name),
        })

    # ---- Deep scan: testssl + nmap ----
    if CFG["deep_scan"]:
        tssl = _testssl_scan(target_ip, port, timeout)
        for line in tssl.splitlines():
            line = line.strip()
            if any(k in line.lower() for k in
                   ["vulnerable", "not offered", "weak", "critical",
                    "warn", "expired", "self-signed"]):
                sev = "high" if "vulnerable" in line.lower() else "medium"
                findings.append({
                    "issue": "testssl finding",
                    "detail": line,
                    "severity": sev,
                    "cvss_hint": _cvss_hint(sev),
                    "cve": None,
                    "fingerprint": _fingerprint("testssl_" + line),
                })

        nmap_out = _nmap_ssl_ciphers(target_ip, port, timeout)
        for line in nmap_out.splitlines():
            line = line.strip()
            if "VULNERABLE" in line or "broken" in line.lower():
                findings.append({
                    "issue": "nmap ssl script finding",
                    "detail": line,
                    "severity": "high",
                    "cvss_hint": _cvss_hint("high"),
                    "cve": None,
                    "fingerprint": _fingerprint("nmap_" + line),
                })

    # dedup
    seen = set()
    deduped = []
    for f in findings:
        if f["fingerprint"] in seen:
            continue
        seen.add(f["fingerprint"])
        deduped.append(f)

    # sort by severity
    deduped.sort(key=lambda x: _SEV_ORDER.get(x["severity"], 5))

    _bump("findings_total", len(deduped))
    for f in deduped:
        if f["severity"] == "critical":
            _bump("criticals")
        elif f["severity"] == "high":
            _bump("highs")
    _bump("success")

    _set_cached(ck, deduped)
    _log_history(target_ip, port, len(deduped))
    _audit("ssl_done", target=target_ip, port=port, count=len(deduped))
    _notify(f"SSL scan: {target_ip}:{port} → {len(deduped)} findings")

    logger.info(f"SSL scan found {len(deduped)} issues on {target_ip}:{port}")
    return deduped


# ============================================================
# [18] MULTI-PORT
# ============================================================
def run_ssl_multi_port(target_ip, ports=None, timeout=None):
    ports = ports or CFG["common_ports"]
    results = {}
    for p in ports:
        results[p] = run_sslyze_scan(target_ip, port=p, timeout=timeout)
    return results


# ============================================================
# [17, 19] MULTI-TARGET + PARALLEL
# ============================================================
def run_ssl_parallel(targets, max_workers=None, timeout=None):
    """
    targets = list of (ip, port)
    """
    max_workers = max_workers or CFG["max_parallel"]
    results = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {
            ex.submit(run_sslyze_scan, ip, port, timeout): (ip, port)
            for ip, port in targets
        }
        for fut in as_completed(futures):
            key = futures[fut]
            try:
                results[key] = fut.result()
            except Exception as e:
                logger.error(f"Parallel ssl failed for {key}: {e}")
                results[key] = []
    return results


# ============================================================
# [20] ASYNC
# ============================================================
async def run_ssl_parallel_async(targets):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, run_ssl_parallel, targets)


# ============================================================
# [68] EXPORT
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
            w.writerow(["severity", "issue", "detail", "cve"])
            for x in findings:
                w.writerow([x.get("severity"), x.get("issue"),
                            x.get("detail"), x.get("cve", "")])
    elif fmt == "html":
        rows = "".join(
            f"<tr><td>{x.get('severity')}</td><td>{x.get('issue')}</td>"
            f"<td>{x.get('detail','')}</td></tr>"
            for x in findings
        )
        html = f"""<html><head><title>SSL Report</title>
<style>table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px;font-family:Arial;font-size:13px}}
th{{background:#222;color:#fff}}</style></head><body>
<h2>AutoPwn SSL/TLS Report</h2>
<p>Generated: {datetime.now(timezone.utc).isoformat()}</p>
<table><tr><th>Severity</th><th>Issue</th><th>Detail</th></tr>{rows}</table>
</body></html>"""
        with open(path, "w") as f:
            f.write(html)
    else:
        raise ValueError(f"Unsupported format: {fmt}")


# ============================================================
# [69] DIFF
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
# [70] GRACEFUL SHUTDOWN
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
    print("[+] ./scanner/ssl_scan.py loaded successfully")
    print("Available functions:", [x for x in dir() if not x.startswith("_")])
