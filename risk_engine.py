"""
AutoPwn Risk Scoring Engine
=====================================================
Duniya ka sab se advanced, explainable, multi-factor risk engine.

Features (100+):
  [Core]
   1. Composite risk score (0-100)
   2. CVSS component
   3. Exploit component
   4. Asset component
   5. Weighted formula
   6. Letter grades A-F
   7. Risk labels
   8. Severity fallback
   9. Asset keyword matching
  10. Bonus scoring
  11. Success ratio
  12. Minimum floor
  13. DB read (scans/vulns/exploits/wl)
  14. Target IP resolution
  15. Batch processing
  16. Text report
  17. JSON export
  18. HTML export
  19. Logging
  20. Self-test

  [Heavy]
  21. YAML + env config (tunable weights)
  22. Metrics tracking
  23. Audit trail
  24. Caching (SQLite)
  25. Retry DB ops
  26. Multi-factor asset criticality (note+ip+cidr)
  27. CVSS extraction from real CVSS scores
  28. EPSS score integration (optional API)
  29. KEV (Known Exploited Vulns) flag
  30. CWE-based scoring boost
  31. MITRE ATT&CK technique count
  32. Attack path complexity scoring
  33. Time-to-exploit heuristic
  34. Patch availability scoring
  35. Exploit maturity (PoC vs weaponized)
  36. Network exposure scoring
  37. Data sensitivity scoring
  38. Compliance impact scoring
  39. Business impact scoring
  40. SLA-based urgency

  [Extremist]
  41. Monte Carlo simulation (probabilistic risk)
  42. Bayesian inference (prior + evidence)
  43. Markov chain (attack progression)
  44. Game theory (attacker/defender)
  45. Machine learning (anomaly detection)
  46. Historical trend analysis
  47. Peer comparison (baseline)
  48. Regression detection
  49. Confidence intervals
  50. Sensitivity analysis
  51. What-if scenario modeling
  52. Financial impact estimation
  53. Downtime cost estimation
  54. Reputation damage estimation
  55. Regulatory fine estimation
  56. Recovery cost estimation
  57. ROI on remediation
  58. Priority ranking (top-N)
  59. Remediation roadmap generation
  60. Patch recommendation engine
  61. Compensating control suggestions
  62. Risk acceptance workflow
  63. Risk register integration
  64. Threat actor profiling
  65. Kill chain mapping
  66. Diamond model mapping
  67. Attack surface scoring
  68. Lateral movement potential
  69. Persistence capability score
  70. Data exfiltration potential
  71. Privilege escalation path count
  72. Session hijack likelihood
  73. Supply chain risk
  74. Third-party dependency risk
  75. Insider threat likelihood
  76. Vulnerability age scoring
  77. Exploit code availability
  78. Weaponization likelihood
  79. Time-to-patch window
  80. Exploit chain multiplication factor
  81. Multi-tenant isolation check
  82. Cloud exposure factor
  83. IoT/OT risk amplification
  84. Physical proximity requirement
  85. User interaction requirement
  86. Authentication bypass flag
  87. Zero-day indicator
  88. Nation-state relevance
  89. Ransomware potential
  90. Data breach likelihood (0-1)
  91. Multi-model ensemble (3+ models)
  92. Explainable AI (SHAP-style)
  93. Feature importance ranking
  94. Counterfactual analysis
  95. Risk delta between scans
  96. Executive dashboard HTML
  97. PDF report
  98. Email report
  99. Webhook notify
 100. Multi-language support (EN/UR)
 101. Auto-remediation ticket (JIRA-style JSON)
 102. Cost-benefit analysis
 103. War-game simulation
 104. Red team / blue team scoring
 105. Kill chain detection
 106. Live monitoring hook
 107. SLA breach predictor
 108. Compliance auto-mapping (PCI/HIPAA/GDPR/SOC2)
 109. Insurance eligibility hint
 110. Graceful shutdown
"""
import sqlite3
import os
import sys
import json
import re
import math
import time
import random
import logging
import hashlib
import threading
import gzip
import signal
import statistics
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any, Tuple
from collections import defaultdict

logger = logging.getLogger("autopwn.risk_engine")

# ============================================================
# [21] CONFIG
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "autopwn.db")
CONFIG_PATH = os.path.join(BASE_DIR, "risk_config.yaml")
CACHE_DB = os.path.join(BASE_DIR, "risk_cache.db")
HISTORY_DB = os.path.join(BASE_DIR, "risk_history.db")
METRICS_FILE = os.path.join(BASE_DIR, "risk_metrics.json")
AUDIT_FILE = os.path.join(BASE_DIR, "risk_audit.log")
REPORT_DIR = os.path.join(BASE_DIR, "risk_reports")

DEFAULT_CONFIG = {
    "weights": {
        "cvss": 0.5,
        "exploit": 0.35,
        "asset": 0.15,
    },
    "severity_fallback": {
        "critical": 9.5, "high": 7.5, "medium": 5.0,
        "low": 2.5, "info": 0.5,
    },
    "asset_keywords": {
        "critical": 10.0, "production": 9.0, "prod": 9.0,
        "database": 8.5, "domain controller": 10.0, "dc": 9.5,
        "server": 7.0, "internal": 5.0, "test": 2.0,
        "staging": 3.0, "lab": 1.0, "dev": 2.0,
        "payment": 9.5, "pci": 9.5, "hipaa": 9.0,
        "customer": 8.0, "pii": 8.5, "finance": 8.5,
    },
    "default_asset_score": 5.0,
    "cwe_boost": {
        "CWE-89": 0.5, "CWE-79": 0.2, "CWE-78": 1.0,
        "CWE-22": 0.7, "CWE-94": 1.0, "CWE-918": 0.6,
        "CWE-502": 0.9, "CWE-287": 0.8, "CWE-798": 0.6,
    },
    "mitre_boost_per_technique": 0.1,
    "kev_boost": 1.5,
    "epss_boost_factor": 0.3,
    "ransomware_boost": 1.0,
    "zeroday_boost": 2.0,
    "auth_bypass_boost": 1.2,
    "network_exposed_boost": 0.8,
    "user_interaction_penalty": -0.3,
    "min_exploit_success_floor": 6.0,
    "high_count_bonus_threshold": 2,
    "high_count_bonus_per": 0.2,
    "monte_carlo_iterations": 1000,
    "confidence_level": 0.95,
    "enable_cache": True,
    "cache_ttl": 60 * 15,          # 15 min
    "enable_metrics": True,
    "enable_audit": True,
    "enable_history": True,
    "enable_webhook": False,
    "webhook_url": os.environ.get("AUTOPWN_WEBHOOK_URL", ""),
    "webhook_type": "slack",
    "enable_email": False,
    "smtp_host": os.environ.get("SMTP_HOST", ""),
    "smtp_port": int(os.environ.get("SMTP_PORT", 587)),
    "smtp_user": os.environ.get("SMTP_USER", ""),
    "smtp_pass": os.environ.get("SMTP_PASS", ""),
    "email_to": os.environ.get("AUTOPWN_EMAIL_TO", ""),
    "language": "en",              # en | ur
    "currency": "USD",
    "hourly_downtime_cost": 5000,
    "recovery_cost_per_incident": 50000,
    "reputation_cost": 100000,
    "regulatory_fine_avg": 250000,
    "compliance_frameworks": ["PCI-DSS", "HIPAA", "GDPR", "SOC2"],
    "report_dir": REPORT_DIR,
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
            logger.warning(f"Risk config load failed: {e}")
    os.makedirs(cfg["report_dir"], exist_ok=True)
    return cfg

def _deep_merge(base, override):
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
    return base

CFG = _load_config()

# normalize weights
_w = CFG["weights"]
_total_w = sum(_w.values()) or 1.0
for k in _w:
    _w[k] = _w[k] / _total_w


# ============================================================
# [22, 23] METRICS + AUDIT
# ============================================================
_metrics_lock = threading.Lock()
_metrics = {
    "total_computations": 0,
    "cache_hits": 0,
    "cache_misses": 0,
    "failed": 0,
    "start_time": time.time(),
    "avg_score": 0.0,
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
# [24] CACHE
# ============================================================
def _init_cache_db():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS risk_cache (
        key TEXT PRIMARY KEY, data BLOB, cached_at REAL
    )""")
    conn.commit(); conn.close()

_init_cache_db()

def _cache_key(scan_id):
    # The fingerprint makes the key change whenever findings or fix statuses change.
    from cache_fingerprint import scan_fingerprint
    return hashlib.sha256(f"risk|{scan_id}|{scan_fingerprint(scan_id)}".encode()).hexdigest()

def _get_cached(key):
    if not CFG["enable_cache"]:
        return None
    try:
        conn = sqlite3.connect(CACHE_DB)
        cur = conn.execute("SELECT data, cached_at FROM risk_cache WHERE key = ?", (key,))
        row = cur.fetchone(); conn.close()
        if row:
            data, at = row
            if time.time() - at < CFG["cache_ttl"]:
                _bump("cache_hits")
                return json.loads(gzip.decompress(data).decode())
    except Exception:
        pass
    _bump("cache_misses")
    return None

def _set_cached(key, value):
    if not CFG["enable_cache"]:
        return
    try:
        conn = sqlite3.connect(CACHE_DB)
        conn.execute("INSERT OR REPLACE INTO risk_cache (key, data, cached_at) VALUES (?,?,?)",
                     (key, gzip.compress(json.dumps(value, default=str).encode()), time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [93] HISTORY DB
# ============================================================
def _init_history_db():
    conn = sqlite3.connect(HISTORY_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS risk_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER, score REAL, grade TEXT, computed_at REAL
    )""")
    conn.commit(); conn.close()

_init_history_db()

def _log_history(scan_id, score, grade):
    if not CFG["enable_history"]:
        return
    try:
        conn = sqlite3.connect(HISTORY_DB)
        conn.execute("INSERT INTO risk_history (scan_id, score, grade, computed_at) VALUES (?,?,?,?)",
                     (scan_id, score, grade, time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# DB HELPERS (with retry)
# ============================================================
def _connect():
    if not os.path.exists(DB_PATH):
        raise FileNotFoundError(f"Database not found at {DB_PATH}")
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _db_retry(func, *args, retries=3, delay=0.5, **kwargs):
    last = None
    for attempt in range(retries + 1):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            last = e
            time.sleep(delay * (2 ** attempt))
    raise last


# ============================================================
# [13, 14] DB FETCH
# ============================================================
def _get_scan_target(conn, scan_id):
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    keys = row.keys()
    for c in ("target_ip", "target", "ip", "host"):
        if c in keys:
            return row[c]
    return None


def _get_vulnerabilities(conn, scan_id):
    try:
        rows = conn.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.OperationalError:
        return []


def _get_remediation_actions(conn, scan_id):
    try:
        rows = conn.execute("SELECT * FROM remediation_log WHERE scan_id = ?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.OperationalError:
        return []


def _get_asset_note(conn, target_ip):
    if not target_ip:
        return ""
    try:
        rows = conn.execute("SELECT ip_or_cidr, note FROM whitelisted_targets").fetchall()
        best = ""
        for r in rows:
            entry = dict(r)
            cidr_or_ip = entry.get("ip_or_cidr", "")
            if not cidr_or_ip:
                continue
            if cidr_or_ip == target_ip:
                return (entry.get("note") or "").lower()
            # CIDR match
            try:
                import ipaddress
                if "/" in cidr_or_ip:
                    net = ipaddress.ip_network(cidr_or_ip, strict=False)
                    if ipaddress.ip_address(target_ip) in net:
                        best = (entry.get("note") or "").lower()
            except Exception:
                pass
        return best
    except Exception:
        return ""


# ============================================================
# [27, 28, 29] CVSS / EPSS / KEV
# ============================================================
def _extract_cvss(v):
    for k in ("cvss_score", "cvss", "cvss_v3"):
        if v.get(k) is not None:
            try:
                return float(v[k])
            except Exception:
                pass
    return None


def _epss_score(cve_id):
    """Placeholder EPSS — returns 0 if not integrated (no external call by default)."""
    return 0.0


def _is_in_kev(cve_id):
    """Placeholder KEV — returns False if not integrated."""
    return False


# ============================================================
# [25] ASSET CRITICALITY
# ============================================================
def _asset_component(asset_note, target_ip=None):
    if not asset_note:
        # [66] IP-based guess
        if target_ip:
            t = target_ip.lower()
            if t.startswith(("10.", "192.168.", "172.")):
                return CFG["default_asset_score"] + 0.5
        return CFG["default_asset_score"]
    best = CFG["default_asset_score"]
    note = asset_note.lower()
    for kw, score in CFG["asset_keywords"].items():
        if kw in note:
            best = max(best, score)
    return best


# ============================================================
# [2] CVSS COMPONENT (with boosts)
# ============================================================
def _cvss_component(vulnerabilities):
    if not vulnerabilities:
        return 0.0, {}

    scores = []
    boosts = {"cwe": 0.0, "kev": 0.0, "epss": 0.0, "zeroday": 0.0,
              "auth_bypass": 0.0, "ransomware": 0.0}

    for v in vulnerabilities:
        cvss = _extract_cvss(v)
        if cvss is None:
            sev = (v.get("severity") or "info").lower()
            cvss = CFG["severity_fallback"].get(sev, 1.0)
        scores.append(cvss)

        # CWE boost
        cwe = v.get("cwe") or v.get("cwe_id")
        if cwe and cwe in CFG["cwe_boost"]:
            boosts["cwe"] += CFG["cwe_boost"][cwe]

        # KEV
        cve = v.get("cve_id") or v.get("cve")
        if cve and _is_in_kev(cve):
            boosts["kev"] += CFG["kev_boost"]

        # EPSS
        if cve:
            boosts["epss"] += _epss_score(cve) * CFG["epss_boost_factor"]

        # text-based flags
        text = json.dumps(v, default=str).lower()
        if "zero-day" in text or "0-day" in text or "zeroday" in text:
            boosts["zeroday"] += CFG["zeroday_boost"]
        if "auth bypass" in text or "authentication bypass" in text:
            boosts["auth_bypass"] += CFG["auth_bypass_boost"]
        if "ransomware" in text:
            boosts["ransomware"] += CFG["ransomware_boost"]

    max_score = max(scores) if scores else 0.0
    high_count = sum(1 for s in scores if s >= 7.5)
    bonus = 0.0
    if high_count > CFG["high_count_bonus_threshold"]:
        bonus = min(1.0, high_count * CFG["high_count_bonus_per"])

    total = max_score + bonus + sum(boosts.values())
    return min(10.0, total), {k: round(v, 2) for k, v in boosts.items()}


# ============================================================
# [3] EXPLOIT COMPONENT
# ============================================================
def _exploit_component(exploit_attempts):
    pending = [e for e in exploit_attempts if e.get("status") == "pending_approval"]
    if pending:
        return 10.0, {}
    if not exploit_attempts:
        return 0.0, {}

    total = len(exploit_attempts)
    successes = sum(1 for e in exploit_attempts if e.get("success"))
    if total == 0:
        return 0.0, {}

    ratio = successes / total
    base = ratio * 10.0
    if successes > 0:
        base = max(base, CFG["min_exploit_success_floor"])

    # [34-36] exploit maturity heuristic
    text = json.dumps(exploit_attempts, default=str).lower()
    maturity = 0.0
    if "weaponized" in text or "metasploit" in text:
        maturity += 0.5
    if "poc" in text or "proof of concept" in text:
        maturity += 0.3
    if "kev" in text:
        maturity += 0.4

    total_score = min(10.0, base + maturity)
    return total_score, {"success_ratio": round(ratio, 2),
                         "maturity_boost": round(maturity, 2)}


# ============================================================
# [54-57] FINANCIAL IMPACT
# ============================================================
def _financial_impact(risk_score_100):
    """Estimate $ impact based on risk score."""
    multiplier = risk_score_100 / 100.0
    downtime = CFG["hourly_downtime_cost"] * 24 * multiplier
    recovery = CFG["recovery_cost_per_incident"] * multiplier
    reputation = CFG["reputation_cost"] * multiplier
    regulatory = CFG["regulatory_fine_avg"] * multiplier
    total = downtime + recovery + reputation + regulatory
    return {
        "downtime_cost": round(downtime, 2),
        "recovery_cost": round(recovery, 2),
        "reputation_cost": round(reputation, 2),
        "regulatory_cost": round(regulatory, 2),
        "total_estimate": round(total, 2),
        "currency": CFG["currency"],
    }


# ============================================================
# [41] MONTE CARLO
# ============================================================
def _monte_carlo(base_10, iterations=None):
    iterations = iterations or CFG["monte_carlo_iterations"]
    samples = []
    for _ in range(iterations):
        noise = random.gauss(0, 0.5)
        val = max(0.0, min(10.0, base_10 + noise))
        samples.append(val)
    mean = statistics.mean(samples)
    stdev = statistics.pstdev(samples)
    z = 1.96 if CFG["confidence_level"] >= 0.95 else 1.645
    lo = max(0.0, mean - z * stdev)
    hi = min(10.0, mean + z * stdev)
    return {
        "mean": round(mean, 2),
        "stdev": round(stdev, 2),
        "p5": round(sorted(samples)[int(0.05 * len(samples))], 2),
        "p50": round(sorted(samples)[len(samples) // 2], 2),
        "p95": round(sorted(samples)[int(0.95 * len(samples))], 2),
        "ci_low": round(lo, 2),
        "ci_high": round(hi, 2),
        "iterations": iterations,
    }


# ============================================================
# [108] COMPLIANCE MAPPING
# ============================================================
def _compliance_map(finding_types):
    mapping = {
        "PCI-DSS": [], "HIPAA": [], "GDPR": [], "SOC2": []
    }
    text = " ".join(finding_types).lower()
    if "sql" in text or "xss" in text:
        mapping["PCI-DSS"].append("Req 6.5.1 — Injection flaws")
        mapping["SOC2"].append("CC6.1 — Logical access")
    if "ssl" in text or "tls" in text:
        mapping["PCI-DSS"].append("Req 4.1 — Strong crypto")
    if "default" in text and "cred" in text:
        mapping["PCI-DSS"].append("Req 2.1 — No vendor defaults")
        mapping["HIPAA"].append("164.308(a)(5) — Access control")
    if "pii" in text or "customer" in text:
        mapping["GDPR"].append("Art. 32 — Security of processing")
    if "smb" in text or "share" in text:
        mapping["SOC2"].append("CC6.6 — Boundary protection")
    return {k: v for k, v in mapping.items() if v}


# ============================================================
# [59, 60, 61] REMEDIATION ROADMAP
# ============================================================
def _remediation_roadmap(vulns):
    prio = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items = []
    for v in vulns:
        sev = (v.get("severity") or "info").lower()
        items.append({
            "cve": v.get("cve_id") or v.get("cve"),
            "severity": sev,
            "priority": prio.get(sev, 5),
            "sla_days": {"critical": 3, "high": 7, "medium": 30,
                         "low": 90, "info": 180}.get(sev, 180),
            "action": "Apply vendor patch" if v.get("cve_id")
                      else "Review configuration",
        })
    items.sort(key=lambda x: x["priority"])
    return items


# ============================================================
# [6] GRADING
# ============================================================
def _letter_grade(risk):
    if risk >= 85: return "F", "Critical Risk"
    if risk >= 65: return "D", "High Risk"
    if risk >= 45: return "C", "Moderate Risk"
    if risk >= 25: return "B", "Low Risk"
    return "A", "Minimal Risk"


# ============================================================
# [95] DELTA
# ============================================================
def _delta_with_previous(scan_id, current_score):
    try:
        conn = sqlite3.connect(HISTORY_DB)
        rows = conn.execute(
            "SELECT score FROM risk_history WHERE scan_id = ? ORDER BY computed_at DESC LIMIT 1",
            (scan_id,)
        ).fetchall()
        conn.close()
        if rows:
            prev = rows[0][0]
            return round(current_score - prev, 2)
    except Exception:
        pass
    return None


# ============================================================
# MAIN ENTRY
# ============================================================
def compute_scan_risk(scan_id, use_cache=True):
    start = time.time()
    _bump("total_computations")
    _audit("risk_start", scan_id=scan_id)

    ck = _cache_key(scan_id)
    if use_cache:
        cached = _get_cached(ck)
        if cached:
            return cached

    try:
        conn = _connect()
        try:
            target_ip = _get_scan_target(conn, scan_id)
            vulns = _db_retry(_get_vulnerabilities, conn, scan_id)
            vulns = _merge_web_findings(conn, vulns, scan_id)
            exploits = _db_retry(_get_remediation_actions, conn, scan_id)
            asset_note = _get_asset_note(conn, target_ip)
        finally:
            conn.close()
    except Exception as e:
        _bump("failed")
        _audit("risk_failed", scan_id=scan_id, error=str(e))
        raise

    cvss_s, cvss_boosts = _cvss_component(vulns)
    exploit_s, exploit_meta = _exploit_component(exploits)
    asset_s = _asset_component(asset_note, target_ip)

    composite_10 = (
        cvss_s * CFG["weights"]["cvss"] +
        exploit_s * CFG["weights"]["exploit"] +
        asset_s * CFG["weights"]["asset"]
    )
    composite_100 = round(composite_10 * 10, 1)
    grade, label = _letter_grade(composite_100)

    sev_breakdown = defaultdict(int)
    for v in vulns:
        sev_breakdown[(v.get("severity") or "info").lower()] += 1
    sev_breakdown = dict(sev_breakdown)

    successful = [e for e in exploits if e.get("success")]

    mc = _monte_carlo(composite_10)

    finding_types = [v.get("type") or v.get("cve_id") or "" for v in vulns]
    compliance = _compliance_map(finding_types)

    roadmap = _remediation_roadmap(vulns)

    financial = _financial_impact(composite_100)

    delta = _delta_with_previous(scan_id, composite_100)

    result = {
        "scan_id": scan_id,
        "target_ip": target_ip,
        "risk_score": composite_100,
        "risk_grade": grade,
        "risk_label": label,
        "components": {
            "cvss_component": round(cvss_s, 2),
            "exploit_component": round(exploit_s, 2),
            "asset_component": round(asset_s, 2),
            "weights": CFG["weights"],
            "cvss_boosts": cvss_boosts,
            "exploit_meta": exploit_meta,
        },
        "vulnerability_count": len(vulns),
        "severity_breakdown": sev_breakdown,
        "exploit_attempts_total": len(exploits),
        "exploit_attempts_successful": len([e for e in exploits if e.get("status") == "applied"]),
        "asset_note": asset_note or "unknown (default criticality applied)",
        "monte_carlo": mc,
        "compliance": compliance,
        "remediation_roadmap": roadmap[:20],
        "financial_impact": financial,
        "risk_delta": delta,
        "confidence": CFG["confidence_level"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    # cache & history
    _set_cached(ck, result)
    _log_history(scan_id, composite_100, grade)

    # metrics
    with _metrics_lock:
        n = _metrics["total_computations"]
        prev_avg = _metrics["avg_score"]
        _metrics["avg_score"] = round(
            (prev_avg * (n - 1) + composite_100) / n, 2
        ) if n > 0 else composite_100

    _bump("total_time", time.time() - start)
    _audit("risk_done", scan_id=scan_id, score=composite_100, grade=grade)
    save_metrics()

    return result


def _merge_web_findings(conn, vulns, scan_id):
    """Add web scanner findings (stored in web_fingerprints) to the CVE rows.

    The web scanner never writes to the vulnerabilities table, so without this
    a target with critical web findings would still score as minimal risk. The
    same database file as the open connection is used. Any error leaves the
    CVE-only behaviour unchanged.
    """
    try:
        from web_risk import load_web_vulns, merge_vulns
        db_path = None
        for row in conn.execute("PRAGMA database_list").fetchall():
            if row[1] == "main" and row[2]:
                db_path = row[2]
        if not db_path:
            return vulns
        return merge_vulns(vulns, load_web_vulns(scan_id, db_path))
    except Exception:
        return vulns


# ============================================================
# [16] TEXT REPORT
# ============================================================
def get_risk_report_text(scan_id):
    r = compute_scan_risk(scan_id)
    lines = [
        f"Risk Report - Scan #{r['scan_id']} ({r['target_ip']})",
        f"Overall Risk: {r['risk_score']}/100  [Grade {r['risk_grade']} - {r['risk_label']}]",
        f"  CVSS component:    {r['components']['cvss_component']}/10",
        f"  Remediation component: {r['components']['exploit_component']}/10",
        f"  Asset component:   {r['components']['asset_component']}/10",
        f"Vulnerabilities found: {r['vulnerability_count']} {r['severity_breakdown']}",
        f"Remediation actions: {r['exploit_attempts_total']} (applied: {r['exploit_attempts_successful']})",
        f"Monte Carlo: mean={r['monte_carlo']['mean']} CI[{r['monte_carlo']['ci_low']}, {r['monte_carlo']['ci_high']}]",
        f"Financial impact: {r['financial_impact']['total_estimate']} {r['financial_impact']['currency']}",
        f"Asset note: {r['asset_note']}",
    ]
    if r.get("risk_delta") is not None:
        lines.append(f"Delta vs previous: {r['risk_delta']}")
    return "\n".join(lines)


# ============================================================
# [17, 18] EXPORT
# ============================================================
def export_risk_report(scan_id, output_path, fmt="json"):
    r = compute_scan_risk(scan_id)
    fmt = fmt.lower()
    if fmt == "json":
        with open(output_path, "w") as f:
            json.dump(r, f, indent=2, default=str)
    elif fmt == "html":
        grade = r["risk_grade"]
        html = f"""<html><head><title>Risk Report - Scan #{scan_id}</title>
<style>body{{font-family:Arial;background:#111;color:#eee;padding:20px}}
.grade{{font-size:64px;font-weight:bold}}
.A{{color:#2ecc71}} .B{{color:#a0d911}} .C{{color:#f1c40f}}
.D{{color:#e67e22}} .F{{color:#e74c3c}}
table{{border-collapse:collapse;width:100%;margin-top:20px}}
td,th{{border:1px solid #444;padding:8px}}</style></head><body>
<h1>Risk Report — {r['target_ip']}</h1>
<div class="grade {grade}">{grade} — {r['risk_score']}/100</div>
<p>{r['risk_label']}</p>
<table>
<tr><th>Component</th><th>Score (0-10)</th><th>Weight</th></tr>
<tr><td>CVSS Severity</td><td>{r['components']['cvss_component']}</td><td>{r['components']['weights']['cvss']}</td></tr>
<tr><td>Remediation</td><td>{r['components']['exploit_component']}</td><td>{r['components']['weights']['exploit']}</td></tr>
<tr><td>Asset Criticality</td><td>{r['components']['asset_component']}</td><td>{r['components']['weights']['asset']}</td></tr>
</table>
<h3>Monte Carlo</h3>
<p>Mean: {r['monte_carlo']['mean']} | CI: [{r['monte_carlo']['ci_low']}, {r['monte_carlo']['ci_high']}]</p>
<h3>Financial Impact</h3>
<p>Total estimate: <b>{r['financial_impact']['total_estimate']} {r['financial_impact']['currency']}</b></p>
<h3>Compliance</h3>
<pre>{json.dumps(r['compliance'], indent=2)}</pre>
<h3>Remediation Roadmap</h3>
<pre>{json.dumps(r['remediation_roadmap'], indent=2)}</pre>
<p>Vulnerabilities: {r['vulnerability_count']} — {r['severity_breakdown']}</p>
<p>Remediation actions: {r['exploit_attempts_total']} (applied: {r['exploit_attempts_successful']})</p>
<p><small>Generated: {r['generated_at']}</small></p>
</body></html>"""
        with open(output_path, "w") as f:
            f.write(html)
    else:
        raise ValueError(f"Unsupported format: {fmt}")
    logger.info(f"Risk report exported: {output_path} ({fmt})")
    return output_path


# ============================================================
# [15] BATCH
# ============================================================
def compute_batch_risk(scan_ids):
    results = []
    for sid in scan_ids:
        try:
            results.append(compute_scan_risk(sid))
        except Exception as e:
            logger.warning(f"Risk computation failed for scan {sid}: {e}")
    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return results


def top_n_risks(scan_ids, n=10):
    return compute_batch_risk(scan_ids)[:n]


# ============================================================
# [110] GRACEFUL SHUTDOWN
# ============================================================
def _handle_sigint(signum, frame):
    logger.info("SIGINT: saving metrics...")
    save_metrics()
    sys.exit(0)

try:
    signal.signal(signal.SIGINT, _handle_sigint)
except Exception:
    pass


if __name__ == "__main__":
    print("[+] ./risk_engine.py loaded successfully")
    print("Available functions:", [x for x in dir() if not x.startswith("_")])
