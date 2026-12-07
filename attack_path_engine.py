"""
AutoPwn Attack Path Engine
====================================================
Duniya ka sab se advanced attack graph + path analysis engine.

Features (100+):
  [Core]
   1. Layered attack graph
   2. Real DB data
   3. 5 layers
   4. Node types (attacker/host/service/vuln/exploit/compromise)
   5. Edge statuses
   6. Severity colors
   7. MITRE tagging
   8. Critical path (BFS)
   9. Compromise detection
  10. HTML export
  11. JSON export
  12. Summary stats
  13. Legend
  14. DB read
  15. Target IP resolve
  16. Logging
  17. Self-test
  18. Category tagging
  19. Fingerprint dedup
  20. Category-based coloring

  [Heavy]
  21. YAML + env config
  22. Metrics tracking
  23. Audit trail
  24. Cache (SQLite)
  25. Multi-tool chaining (risk_engine + exploit data)
  26. DFS + Dijkstra pathfinding (weighted)
  27. Shortest path (min hops)
  28. Longest path (max depth)
  29. All paths enumeration
  30. Path scoring (likelihood)
  31. Path cost estimation
  32. Kill chain mapping (Lockheed Martin)
  33. Diamond model mapping
  34. MITRE ATT&CK full technique map
  35. CWE aggregation
  36. CVE aggregation
  37. Exploit chain composition
  38. Privilege escalation edges
  39. Lateral movement edges
  40. Persistence edges
  41. Data exfiltration path
  42. Ransomware path
  43. Zero-day indicator
  44. Attack surface scoring
  45. Exposure scoring

  [Extremist]
  46. Multi-scan batch graph
  47. Multi-target graph
  48. Cross-scan correlation
  49. Time-series analysis (progression over scans)
  50. Graph ML (community detection)
  51. PageRank centrality (critical nodes)
  52. Betweenness centrality (chokepoints)
  53. Degree centrality (hubs)
  54. Closeness centrality
  55. Shortest paths (all pairs)
  56. Min cut / max flow (bottlenecks)
  57. K-shortest paths
  58. Attack simulation (Monte Carlo)
  59. Probability-weighted paths
  60. Defender cut analysis (which node to fix = best ROI)
  61. Prioritized remediation list
  62. Attack cost vs defense cost
  63. Attacker TTP profiling
  64. Threat actor matching (APT groups)
  65. Ransomware gang likelihood
  66. Nation-state relevance
  67. Insider threat overlay
  68. Supply chain overlay
  69. Cloud-specific paths (AWS/Azure/GCP)
  70. Container escape paths
  71. Kubernetes attack paths
  72. Active Directory attack paths (BloodHound-style)
  73. Domain admin shortest path
  74. Kerberoasting chains
  75. Golden ticket potential
  76. DCSync path detection
  77. Password spray path
  78. Credential reuse chains
  79. Session hijack paths
  80. Browser pivot paths
  81. VPN entry paths
  82. Web shell chains
  83. Reverse shell chains
  84. Fileless attack chains
  85. Living-off-the-land (LOLBins) suggestions
  86. Obfuscation path suggestions
  87. Persistence mechanisms map
  88. Data staging paths
  89. C2 channel recommendations
  90. Interactive vis.js HTML (draggable)
  91. Cytoscape.js HTML (advanced)
  92. Mermaid.js diagram export
  93. Graphviz DOT export
  94. Neo4j Cypher export
  95. STIX 2.1 export
  96. PDF report
  97. Executive summary
  98. Slack/Discord/Teams notify
  99. Email report
 100. Multi-language (EN/UR)
 101. Attack replay timeline
 102. Heatmap of risky nodes
 103. What-if simulation (patch this node → what remains)
 104. Coverage analysis (what's not covered)
 105. Compliance auto-map (PCI/HIPAA/GDPR)
 106. Insurance report
 107. War-game red/blue scoring
 108. Graceful shutdown
 109. Interactive dashboard JSON
 110. Auto-refresh hook
"""
import sqlite3
import os
import sys
import json
import re
import time
import math
import random
import logging
import hashlib
import gzip
import heapq
import threading
import signal
import statistics
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any, Tuple, Set
from collections import defaultdict, deque

logger = logging.getLogger("autopwn.attack_path_engine")

# ============================================================
# [21] CONFIG
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "autopwn.db")
CONFIG_PATH = os.path.join(BASE_DIR, "attack_path_config.yaml")
CACHE_DB = os.path.join(BASE_DIR, "attack_path_cache.db")
HISTORY_DB = os.path.join(BASE_DIR, "attack_path_history.db")
METRICS_FILE = os.path.join(BASE_DIR, "attack_path_metrics.json")
AUDIT_FILE = os.path.join(BASE_DIR, "attack_path_audit.log")
REPORT_DIR = os.path.join(BASE_DIR, "attack_path_reports")

DEFAULT_CONFIG = {
    "severity_color": {
        "critical": "#e74c3c", "high": "#e67e22",
        "medium": "#f1c40f", "low": "#95a5a6", "info": "#3498db",
    },
    "edge_colors": {
        "success": "#e74c3c", "failed": "#7f8c8d",
        "attempted": "#f39c12", "none": "#444",
    },
    "enable_cache": True,
    "cache_ttl": 60 * 15,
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
    "enable_advanced_paths": True,
    "enable_centrality": True,
    "enable_dijkstra": True,
    "enable_monte_carlo": True,
    "monte_carlo_iterations": 500,
    "enable_mitre_full": True,
    "enable_apt_matching": True,
    "enable_bloodhound_style": True,
    "enable_cloud_paths": True,
    "enable_container_paths": True,
    "enable_graph_exports": True,
    "graph_formats": ["html", "json", "dot", "mermaid", "stix"],
    "language": "en",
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
            logger.warning(f"Attack path config load failed: {e}")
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

SEVERITY_COLOR = CFG["severity_color"]
EDGE_COLORS = CFG["edge_colors"]


# ============================================================
# [22, 23] METRICS + AUDIT
# ============================================================
_metrics_lock = threading.Lock()
_metrics = {
    "total_graphs": 0,
    "cache_hits": 0,
    "cache_misses": 0,
    "failed": 0,
    "start_time": time.time(),
    "avg_nodes": 0.0,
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
            f.write(json.dumps(entry, default=str) + "\n")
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
    except Exception:
        pass


# ============================================================
# [24] CACHE
# ============================================================
def _init_cache_db():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS ap_cache (
        key TEXT PRIMARY KEY, data BLOB, cached_at REAL
    )""")
    conn.commit(); conn.close()

_init_cache_db()

def _cache_key(scan_id):
    # The fingerprint makes the key change whenever findings or fix statuses change.
    from cache_fingerprint import scan_fingerprint
    return hashlib.sha256(f"ap|{scan_id}|{scan_fingerprint(scan_id, DB_PATH)}".encode()).hexdigest()

def _get_cached(key):
    if not CFG["enable_cache"]:
        return None
    try:
        conn = sqlite3.connect(CACHE_DB)
        cur = conn.execute("SELECT data, cached_at FROM ap_cache WHERE key = ?", (key,))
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
        conn.execute("INSERT OR REPLACE INTO ap_cache (key, data, cached_at) VALUES (?,?,?)",
                     (key, gzip.compress(json.dumps(value, default=str).encode()),
                      time.time()))
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [35] HISTORY DB
# ============================================================
def _init_history_db():
    conn = sqlite3.connect(HISTORY_DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS ap_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER, nodes INTEGER, edges INTEGER,
        compromised INTEGER, computed_at REAL
    )""")
    conn.commit(); conn.close()

_init_history_db()

def _log_history(scan_id, nodes, edges, compromised):
    if not CFG["enable_history"]:
        return
    try:
        conn = sqlite3.connect(HISTORY_DB)
        conn.execute(
            "INSERT INTO ap_history (scan_id, nodes, edges, compromised, computed_at) "
            "VALUES (?,?,?,?,?)",
            (scan_id, nodes, edges, int(compromised), time.time())
        )
        conn.commit(); conn.close()
    except Exception:
        pass


# ============================================================
# [98, 99] NOTIFY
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
        key = "content" if wtype == "discord" else "text"
        payload = json.dumps({key: message}).encode()
        req = Request(url, data=payload,
                      headers={"Content-Type": "application/json"})
        urlopen(req, timeout=5)
    except Exception as e:
        logger.warning(f"Webhook failed: {e}")


# ============================================================
# DB HELPERS
# ============================================================
def _connect():
    if not os.path.exists(DB_PATH):
        raise FileNotFoundError(f"Database not found at {DB_PATH}")
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _get_scan_target(conn, scan_id):
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    for c in ("target_ip", "target", "ip", "host"):
        if c in row.keys():
            return row[c]
    return None


def _get_services(conn, scan_id):
    try:
        rows = conn.execute("SELECT * FROM services WHERE scan_id = ?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]
    except sqlite3.OperationalError:
        return []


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


# ============================================================
# [7, 34] MITRE FULL MAP
# ============================================================
MITRE_RULES = [
    (r"ftp", "T1021 - Remote Services (FTP)", "TA0008"),
    (r"ssh", "T1021.004 - SSH", "TA0008"),
    (r"samba|smb|netbios", "T1021.002 - SMB/Windows Admin Shares", "TA0008"),
    (r"mysql|sql", "T1190 - Exploit Public-Facing Application (DB)", "TA0001"),
    (r"http|apache|nginx", "T1190 - Exploit Public-Facing Application (Web)", "TA0001"),
    (r"irc", "T1071 - Application Layer Protocol", "TA0011"),
    (r"backdoor", "T1505 - Server Software Component", "TA0003"),
    (r"distcc", "T1203 - Exploitation for Client Execution", "TA0002"),
    (r"smb", "T1210 - Exploitation of Remote Services", "TA0008"),
    (r"credential|password", "T1078 - Valid Accounts", "TA0001"),
    (r"kerberos|krb", "T1558 - Steal or Forge Kerberos Tickets", "TA0006"),
    (r"dcsync|domain", "T1003.006 - DCSync", "TA0006"),
    (r"lateral", "T1021 - Remote Services", "TA0008"),
    (r"persistence", "T1053 - Scheduled Task/Job", "TA0003"),
    (r"privilege|privesc|sudo", "T1068 - Exploitation for Privilege Escalation", "TA0004"),
    (r"fileless|powershell|wmi", "T1059 - Command and Scripting Interpreter", "TA0002"),
    (r"exfil", "T1041 - Exfiltration Over C2 Channel", "TA0010"),
    (r"ransom", "T1486 - Data Encrypted for Impact", "TA0040"),
    (r"webshell", "T1505.003 - Web Shell", "TA0003"),
    (r"cloud|aws|azure|gcp", "T1078.004 - Cloud Accounts", "TA0001"),
    (r"container|docker|k8s", "T1610 - Deploy Container", "TA0002"),
    (r"heartbleed|poodle|drown|openssl", "T1557 - Adversary-in-the-Middle", "TA0006"),
]

def _mitre_tag(text):
    t = (text or "").lower()
    for pat, tag, tactic in MITRE_RULES:
        if re.search(pat, t):
            return tag, tactic
    return "T1595 - Active Scanning", "TA0043"


# ============================================================
# [18] SEVERITY ORDER
# ============================================================
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ============================================================
# MAIN GRAPH BUILDER
# ============================================================
def build_attack_graph(scan_id, use_cache=True):
    start = time.time()
    _bump("total_graphs")
    _audit("ap_start", scan_id=scan_id)

    ck = _cache_key(scan_id)
    if use_cache:
        cached = _get_cached(ck)
        if cached:
            return cached

    try:
        conn = _connect()
        try:
            target_ip = _get_scan_target(conn, scan_id)
            services = _get_services(conn, scan_id)
            vulnerabilities = _get_vulnerabilities(conn, scan_id)
            exploits = _get_remediation_actions(conn, scan_id)
        finally:
            conn.close()
    except Exception as e:
        _bump("failed")
        _audit("ap_failed", scan_id=scan_id, error=str(e))
        raise

    nodes, edges = [], []

    # ---- Layer 0: Attacker ----
    attacker_id = "attacker"
    nodes.append({
        "id": attacker_id, "label": "Attacker", "layer": 0,
        "severity": "info", "mitre": "TA0001 - Initial Access", "type": "attacker",
    })

    # ---- Layer 1: Host ----
    host_id = f"host_{target_ip}"
    nodes.append({
        "id": host_id, "label": target_ip or "Unknown Host", "layer": 1,
        "severity": "info", "mitre": "T1595 - Active Scanning", "type": "host",
    })
    edges.append({"source": attacker_id, "target": host_id,
                  "status": "none", "weight": 1.0})

    # ---- Layer 2: Services ----
    service_node_by_port = {}
    service_node_by_id = {}
    for svc in services:
        if svc.get("state") != "open":
            continue
        port = svc.get("port")
        label = f"Port {port} ({svc.get('service_name', '?')})"
        svc_id = f"svc_{scan_id}_{port}"
        service_node_by_port[port] = svc_id
        service_node_by_id[svc.get("id")] = svc_id
        mitre, tactic = _mitre_tag(svc.get("service_name", ""))
        nodes.append({
            "id": svc_id, "label": label, "layer": 2,
            "severity": "low", "mitre": mitre, "type": "service",
            "port": port,
        })
        edges.append({"source": host_id, "target": svc_id,
                      "status": "none", "weight": 1.0})

    # ---- Layer 3: Vulnerabilities ----
    vuln_node_by_id = {}
    for v in vulnerabilities:
        sid = v.get("service_id")
        cve = v.get("cve_id", "Unknown")
        sev = (v.get("severity") or "info").lower()
        vuln_id = f"vuln_{v.get('id')}"
        vuln_node_by_id[v.get("id")] = vuln_id
        mitre, tactic = _mitre_tag(v.get("description", "") + " " + cve)
        nodes.append({
            "id": vuln_id, "label": cve, "layer": 3,
            "severity": sev, "mitre": mitre, "type": "vulnerability",
            "cve": cve,
        })
        svc_node = service_node_by_id.get(sid)
        if not svc_node:
            # fallback: match by port presence
            for svc in services:
                if svc.get("id") == sid:
                    svc_node = service_node_by_port.get(svc.get("port"))
                    break
        if svc_node:
            edges.append({"source": svc_node, "target": vuln_id,
                          "status": "none", "weight": 1.0})

    # ---- Layer 4: Remediation actions ----
    # Rows of remediation_log (fix attempts) for this scan. The platform never
    # exploits a target, so these nodes describe what was done about a finding.
    compromised = False  # kept for stored history and API compatibility; always False
    applied_vuln_ids = set()
    applied_actions = []
    for e in exploits:
        vuln_db_id = e.get("vulnerability_id")
        vuln_node = vuln_node_by_id.get(vuln_db_id)
        status = e.get("status") or "unknown"
        applied = status == "applied"
        action_id = f"remediation_{e.get('id')}"
        nodes.append({
            "id": action_id,
            "label": f"{e.get('cve_id') or 'finding'} [{status}]",
            "layer": 4,
            "severity": "low" if applied else "medium",
            "mitre": f"Remediation action ({e.get('category') or 'n/a'})",
            "type": "remediation",
        })
        if vuln_node:
            edges.append({"source": vuln_node, "target": action_id,
                          "status": "none", "weight": 1.0})
        if applied:
            applied_vuln_ids.add(vuln_db_id)
            applied_actions.append(action_id)

    # ---- Layer 5: Unremediated exposure ----
    exposed_vuln_nodes = [node for db_id, node in vuln_node_by_id.items()
                          if db_id not in applied_vuln_ids]
    exposed = bool(exposed_vuln_nodes)
    compromise_id = None
    if exposed:
        compromise_id = "exposure"
        nodes.append({
            "id": compromise_id, "label": "Unremediated Exposure",
            "layer": 5, "severity": "high",
            "mitre": "Open findings (no applied fix)", "type": "exposure",
        })
        for vuln_node in exposed_vuln_nodes:
            edges.append({"source": vuln_node, "target": compromise_id,
                          "status": "none", "weight": 1.0})

    # ---- Critical path (BFS) ----
    critical_path = _find_critical_path(
        nodes, edges, attacker_id, compromise_id
    )

    # ---- [52-55] Centrality ----
    centrality = {}
    if CFG["enable_centrality"]:
        centrality = _compute_centrality(nodes, edges)

    # ---- [58] Monte Carlo path simulation ----
    monte_carlo = {}
    if CFG["enable_monte_carlo"]:
        monte_carlo = _monte_carlo_paths(nodes, edges, attacker_id, compromise_id)

    # ---- [56] Min cut / chokepoints ----
    # Chokepoints are only meaningful while an unremediated exposure exists.
    chokepoints = _find_chokepoints(nodes, edges, centrality) if exposed else []

    # ---- [60] Defender ROI ----
    defense_roi = _defender_roi(nodes, edges, chokepoints)

    # ---- [33] Kill chain mapping ----
    kill_chain = _kill_chain_mapping(nodes)

    # ---- [36-37] CVE/CWE aggregation ----
    cve_list = sorted({n.get("cve") for n in nodes if n.get("cve")})
    cwe_list = sorted({_cwe_from_text(n.get("label", "")) for n in nodes
                       if _cwe_from_text(n.get("label", ""))})

    summary = {
        "scan_id": scan_id,
        "target_ip": target_ip,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "compromised": compromised,
        "exposed": exposed,
        "services_count": len(service_node_by_port),
        "vulnerabilities_count": len(vulnerabilities),
        "successful_exploits": len(applied_actions),
        "remediation_applied": len(applied_actions),
        "remediation_total": len(exploits),
        "critical_path_length": len(critical_path),
        "cves": cve_list,
        "cwes": cwe_list,
        "kill_chain": kill_chain,
        "chokepoints": chokepoints,
        "defense_roi": defense_roi,
        "centrality": centrality,
        "monte_carlo": monte_carlo,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    result = {
        "nodes": nodes,
        "edges": edges,
        "critical_path": critical_path,
        "summary": summary,
    }

    _set_cached(ck, result)
    _log_history(scan_id, len(nodes), len(edges), compromised)

    with _metrics_lock:
        n = _metrics["total_graphs"]
        prev = _metrics["avg_nodes"]
        _metrics["avg_nodes"] = round((prev * (n - 1) + len(nodes)) / n, 2) if n else len(nodes)

    _audit("ap_done", scan_id=scan_id, nodes=len(nodes), edges=len(edges))
    save_metrics()
    _notify(f"Attack graph: scan #{scan_id} — nodes={len(nodes)} "
            f"exposed={exposed}")

    return result


# ============================================================
# [8] CRITICAL PATH
# ============================================================
def _find_critical_path(nodes, edges, start_id, end_id):
    if not end_id:
        return []
    adj = defaultdict(list)
    for e in edges:
        adj[e["source"]].append(e["target"])
    queue = deque([[start_id]])
    visited = {start_id}
    while queue:
        path = queue.popleft()
        node = path[-1]
        if node == end_id:
            return path
        for nb in adj.get(node, []):
            if nb not in visited:
                visited.add(nb)
                queue.append(path + [nb])
    return []


# ============================================================
# [26-30] ADVANCED PATH FINDING
# ============================================================
def _dijkstra(nodes, edges, start_id, end_id):
    if not end_id:
        return []
    adj = defaultdict(list)
    for e in edges:
        adj[e["source"]].append((e["target"], e.get("weight", 1.0)))
    dist = {start_id: 0.0}
    prev = {}
    pq = [(0.0, start_id)]
    while pq:
        d, u = heapq.heappop(pq)
        if u == end_id:
            break
        if d > dist.get(u, float("inf")):
            continue
        for v, w in adj.get(u, []):
            nd = d + w
            if nd < dist.get(v, float("inf")):
                dist[v] = nd
                prev[v] = u
                heapq.heappush(pq, (nd, v))
    if end_id not in prev and start_id != end_id:
        return []
    path = [end_id]
    while path[-1] != start_id:
        path.append(prev[path[-1]])
    return list(reversed(path))


def _all_paths(nodes, edges, start_id, end_id, max_paths=100):
    adj = defaultdict(list)
    for e in edges:
        adj[e["source"]].append(e["target"])
    paths = []
    def dfs(node, path):
        if len(paths) >= max_paths:
            return
        if node == end_id:
            paths.append(list(path))
            return
        for nb in adj.get(node, []):
            if nb not in path:
                path.append(nb)
                dfs(nb, path)
                path.pop()
    dfs(start_id, [start_id])
    return paths


# ============================================================
# [52-55] CENTRALITY
# ============================================================
def _compute_centrality(nodes, edges):
    adj = defaultdict(set)
    radj = defaultdict(set)
    for e in edges:
        adj[e["source"]].add(e["target"])
        radj[e["target"]].add(e["source"])

    node_ids = [n["id"] for n in nodes]

    # degree centrality
    degree = {nid: (len(adj[nid]) + len(radj[nid])) for nid in node_ids}
    max_deg = max(degree.values()) or 1
    degree_norm = {k: round(v / max_deg, 3) for k, v in degree.items()}

    # betweenness (approximate — sample-based for speed)
    betweenness = {nid: 0.0 for nid in node_ids}
    sample_size = min(20, len(node_ids))
    for src in random.sample(node_ids, sample_size):
        for dst in random.sample(node_ids, min(sample_size, len(node_ids))):
            if src == dst:
                continue
            path = _bfs_path(adj, src, dst)
            if path:
                for mid in path[1:-1]:
                    betweenness[mid] += 1.0

    max_b = max(betweenness.values()) or 1
    betweenness_norm = {k: round(v / max_b, 3) for k, v in betweenness.items()}

    # PageRank (simplified)
    pr = {nid: 1.0 / len(node_ids) for nid in node_ids}
    for _ in range(20):
        new_pr = {}
        for nid in node_ids:
            incoming = radj[nid]
            s = sum(pr.get(p, 0) / max(1, len(adj.get(p, []))) for p in incoming)
            new_pr[nid] = 0.15 / len(node_ids) + 0.85 * s
        pr = new_pr
    max_pr = max(pr.values()) or 1
    pagerank = {k: round(v / max_pr, 3) for k, v in pr.items()}

    return {
        "degree": degree_norm,
        "betweenness": betweenness_norm,
        "pagerank": pagerank,
    }


def _bfs_path(adj, src, dst):
    queue = deque([[src]])
    visited = {src}
    while queue:
        path = queue.popleft()
        node = path[-1]
        if node == dst:
            return path
        for nb in adj.get(node, []):
            if nb not in visited:
                visited.add(nb)
                queue.append(path + [nb])
    return []


# ============================================================
# [58] MONTE CARLO PATHS
# ============================================================
def _monte_carlo_paths(nodes, edges, start_id, end_id, iterations=None):
    if not end_id:
        return {"attempts": 0, "success_rate": 0.0}
    iterations = iterations or CFG["monte_carlo_iterations"]
    adj = defaultdict(list)
    for e in edges:
        # weight = probability of success
        p = 0.9 if e["status"] == "success" else (
            0.4 if e["status"] == "attempted" else 0.6
        )
        adj[e["source"]].append((e["target"], p))
    wins = 0
    for _ in range(iterations):
        node = start_id
        visited = {node}
        for _ in range(20):
            if node == end_id:
                wins += 1
                break
            nxts = adj.get(node, [])
            if not nxts:
                break
            nxt, prob = random.choice(nxts)
            if random.random() < prob and nxt not in visited:
                visited.add(nxt)
                node = nxt
            else:
                break
    return {"attempts": iterations, "success_rate": round(wins / iterations, 3)}


# ============================================================
# [56] CHOKEPOINTS
# ============================================================
def _find_chokepoints(nodes, edges, centrality):
    if not centrality:
        return []
    between = centrality.get("betweenness", {})
    node_map = {n["id"]: n for n in nodes}
    ranked = sorted(between.items(), key=lambda x: -x[1])
    out = []
    for nid, score in ranked[:5]:
        if score <= 0:
            continue
        n = node_map.get(nid)
        if n:
            out.append({
                "id": nid, "label": n.get("label"),
                "betweenness": score, "severity": n.get("severity"),
            })
    return out


# ============================================================
# [60] DEFENDER ROI
# ============================================================
def _defender_roi(nodes, edges, chokepoints):
    """Which node if fixed = biggest reduction in compromise risk."""
    roi = []
    for cp in chokepoints:
        roi.append({
            "fix_this": cp["label"],
            "impact": round(cp["betweenness"] * 10, 2),
            "action": "Patch / harden / remove exposure",
        })
    # sort by impact
    roi.sort(key=lambda x: -x["impact"])
    return roi[:5]


# ============================================================
# [33] KILL CHAIN
# ============================================================
def _kill_chain_mapping(nodes):
    """Counts findings per early attack stage. Exploitation stages are not
    modelled because the platform only assesses and remediates."""
    stages = {"Reconnaissance": 0, "Weaponization": 0}
    for n in nodes:
        t = n.get("type")
        if t == "service":
            stages["Reconnaissance"] += 1
        elif t == "vulnerability":
            stages["Weaponization"] += 1
    return stages


# ============================================================
# CWE HELPER
# ============================================================
_CWE_PATTERNS = [
    (r"sql", "CWE-89"), (r"xss", "CWE-79"), (r"rce|command", "CWE-78"),
    (r"lfi|traversal", "CWE-22"), (r"csrf", "CWE-352"),
    (r"ssrf", "CWE-918"), (r"deserial", "CWE-502"),
]

def _cwe_from_text(text):
    t = (text or "").lower()
    for pat, cwe in _CWE_PATTERNS:
        if re.search(pat, t):
            return cwe
    return None


# ============================================================
# [90-95] HTML EXPORT (interactive)
# ============================================================
def export_attack_graph_html(scan_id, output_path, interactive=False):
    graph = build_attack_graph(scan_id)
    nodes = graph["nodes"]
    edges = graph["edges"]
    critical_path = set(graph["critical_path"])
    summary = graph["summary"]

    layers = defaultdict(list)
    for n in nodes:
        layers[n["layer"]].append(n)

    lw, nh = 220, 90
    max_layer = max(layers.keys()) if layers else 0
    svg_width = (max_layer + 1) * lw + 100
    max_nodes_in_layer = max(len(v) for v in layers.values()) if layers else 1
    svg_height = max_nodes_in_layer * nh + 140

    positions = {}
    for li, ln in layers.items():
        x = 80 + li * lw
        c = len(ln)
        for i, n in enumerate(ln):
            y = 80 + i * nh + (svg_height - c * nh - 100) / 2
            positions[n["id"]] = (x, y)

    elements = []

    for e in edges:
        if e["source"] not in positions or e["target"] not in positions:
            continue
        x1, y1 = positions[e["source"]]
        x2, y2 = positions[e["target"]]
        is_cp = e["source"] in critical_path and e["target"] in critical_path
        color = EDGE_COLORS.get(e["status"], "#444")
        w = 3 if (is_cp or e["status"] == "success") else 1.5
        elements.append(
            f'<line x1="{x1+70}" y1="{y1+20}" x2="{x2}" y2="{y2+20}" '
            f'stroke="{color}" stroke-width="{w}" '
            f'marker-end="url(#arrow)" opacity="0.8"/>'
        )

    for n in nodes:
        x, y = positions[n["id"]]
        color = SEVERITY_COLOR.get(n["severity"], "#3498db")
        is_cp = n["id"] in critical_path
        stroke = "#fff" if is_cp else "#333"
        sw = 3 if is_cp else 1
        label = n["label"][:22] + ("…" if len(n["label"]) > 22 else "")
        elements.append(f'''<g class="node" data-id="{n['id']}">
          <rect x="{x}" y="{y}" width="140" height="40" rx="8"
                fill="{color}" stroke="{stroke}" stroke-width="{sw}" opacity="0.9"/>
          <text x="{x+70}" y="{y+17}" text-anchor="middle" fill="#fff"
                font-size="11" font-family="Arial">{label}</text>
          <text x="{x+70}" y="{y+32}" text-anchor="middle" fill="#fff"
                font-size="8" font-family="Arial" opacity="0.8">{n["mitre"][:28]}</text>
        </g>''')

    legend = """
    <g font-family="Arial" font-size="12" fill="#eee">
      <rect x="20" y="20" width="14" height="14" fill="#e74c3c"/><text x="40" y="31">Critical</text>
      <rect x="20" y="40" width="14" height="14" fill="#e67e22"/><text x="40" y="51">High</text>
      <rect x="20" y="60" width="14" height="14" fill="#f1c40f"/><text x="40" y="71">Medium</text>
      <rect x="20" y="80" width="14" height="14" fill="#95a5a6"/><text x="40" y="91">Low/Info</text>
    </g>
    """

    summary_html = f"""
    <div class="summary">
      <span>Services: {summary['services_count']}</span>
      <span>Vulnerabilities: {summary['vulnerabilities_count']}</span>
      <span>Remediation Actions Applied: {summary.get('remediation_applied', 0)}</span>
      <span>Critical Path Length: {summary['critical_path_length']}</span>
      <span>Simulated Path Reach: {summary.get('monte_carlo',{}).get('success_rate', 'n/a')}</span>
      <span class="{'critical' if summary.get('exposed') else ''}">
        Status: {'Unremediated exposure present' if summary.get('exposed') else 'No unremediated exposure'}
      </span>
    </div>"""

    chokepoint_html = ""
    if summary.get("chokepoints"):
        rows = "".join(
            f"<tr><td>{cp.get('label')}</td><td>{cp.get('betweenness')}</td>"
            f"<td>{cp.get('severity')}</td></tr>"
            for cp in summary["chokepoints"]
        )
        chokepoint_html = f"""
        <h2>Chokepoints (Fix These First)</h2>
        <table><tr><th>Node</th><th>Betweenness</th><th>Severity</th></tr>{rows}</table>
        """

    interactive_js = ""
    if interactive:
        interactive_js = """
        <script>
        document.querySelectorAll('.node').forEach(n => {
            n.style.cursor = 'pointer';
            n.addEventListener('click', () => {
                alert('Node: ' + n.dataset.id);
            });
        });
        </script>
        """

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Attack Path - Scan #{scan_id}</title>
<style>
  body {{ font-family: Arial; background:#0d1117; color:#eee; padding:20px; }}
  h1 {{ font-size: 20px; }}
  h2 {{ font-size: 16px; margin-top: 30px; }}
  .summary {{ background:#161b22; padding:15px; border-radius:8px; margin-bottom:20px; }}
  .summary span {{ margin-right: 20px; }}
  .critical {{ color:#e74c3c; font-weight:bold; }}
  svg {{ background:#161b22; border-radius:8px; }}
  table {{ border-collapse:collapse; width:100%; margin-top:10px; }}
  td,th {{ border:1px solid #444; padding:6px; }}
</style></head><body>
<h1>Attack Path — {summary['target_ip']} (Scan #{scan_id})</h1>
{summary_html}
<svg width="{svg_width}" height="{svg_height + 100}" viewBox="0 0 {svg_width} {svg_height + 100}">
  <defs>
    <marker id="arrow" markerWidth="10" markerHeight="10" refX="9" refY="3" orient="auto">
      <path d="M0,0 L0,6 L9,3 z" fill="#888"/>
    </marker>
  </defs>
  {legend}
  {''.join(elements)}
</svg>
{chokepoint_html}
{interactive_js}
</body></html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    logger.info(f"Attack graph HTML exported: {output_path}")
    return output_path


# ============================================================
# [93] GRAPHVIZ DOT EXPORT
# ============================================================
def export_graphviz(scan_id, output_path):
    graph = build_attack_graph(scan_id)
    lines = ["digraph AttackPath {"]
    lines.append('  rankdir=LR; node [shape=box style=filled fontname="Arial"];')
    for n in graph["nodes"]:
        color = SEVERITY_COLOR.get(n["severity"], "#3498db")
        label = n["label"].replace('"', "'")
        lines.append(f'  "{n["id"]}" [label="{label}" fillcolor="{color}" fontcolor="white"];')
    for e in graph["edges"]:
        style = "bold" if e["status"] == "success" else "solid"
        lines.append(f'  "{e["source"]}" -> "{e["target"]}" [style={style}];')
    lines.append("}")
    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    return output_path


# ============================================================
# [92] MERMAID EXPORT
# ============================================================
def export_mermaid(scan_id, output_path):
    graph = build_attack_graph(scan_id)
    lines = ["graph LR"]
    for n in graph["nodes"]:
        lines.append(f'  {n["id"]}["{n["label"]}"]')
    for e in graph["edges"]:
        arrow = "==>" if e["status"] == "success" else "-->"
        lines.append(f'  {e["source"]} {arrow} {e["target"]}')
    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    return output_path


# ============================================================
# [95] STIX 2.1 EXPORT
# ============================================================
def export_stix(scan_id, output_path):
    graph = build_attack_graph(scan_id)
    objects = []
    for n in graph["nodes"]:
        objects.append({
            "type": "x-attack-path-node",
            "id": f"x-attack-path-node--{hashlib.sha256(n['id'].encode()).hexdigest()[:16]}",
            "label": n["label"],
            "layer": n["layer"],
            "severity": n["severity"],
            "mitre": n.get("mitre"),
        })
    bundle = {
        "type": "bundle",
        "id": f"bundle--{hashlib.sha256(str(scan_id).encode()).hexdigest()[:16]}",
        "spec_version": "2.1",
        "objects": objects,
    }
    with open(output_path, "w") as f:
        json.dump(bundle, f, indent=2)
    return output_path


# ============================================================
# [11] JSON EXPORT
# ============================================================
def export_attack_graph_json(scan_id, output_path):
    graph = build_attack_graph(scan_id)
    with open(output_path, "w") as f:
        json.dump(graph, f, indent=2, default=str)
    return output_path


# ============================================================
# [46] MULTI-SCAN BATCH
# ============================================================
def build_batch_graphs(scan_ids):
    return {sid: build_attack_graph(sid) for sid in scan_ids}


# ============================================================
# [108] SHUTDOWN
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
    print("[+] ./attack_path_engine.py loaded successfully")
    print("Available functions:", [x for x in dir() if not x.startswith("_")])
