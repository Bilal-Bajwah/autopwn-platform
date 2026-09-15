import logging
from datetime import datetime

from database import create_scan, finish_scan, save_service, save_web_fingerprint, save_vulnerability
from scanner.nmap_scan import run_nmap_scan
from scanner.whatweb_scan import run_whatweb_scan, is_web_port
from scanner.vuln_database import find_matches

logger = logging.getLogger(__name__)


def run_recon(target_ip):
    """
    Full Chapter 3 + Chapter 4 pipeline:
      1. Create scan record
      2. Run Nmap (-sV) -> save each service
      3. Match each service against the vuln lookup table -> save matches
      4. For any open web port, run WhatWeb -> save fingerprints
      5. Mark scan finished
    Returns the scan_id so the caller can fetch full results.
    """
    scan_id = create_scan(target_ip)
    logger.info(f"[Scan #{scan_id}] Starting recon on {target_ip}")

    try:
        services = run_nmap_scan(target_ip)
        logger.info(f"[Scan #{scan_id}] Nmap found {len(services)} entries")

        for svc in services:
            service_id = save_service(
                scan_id,
                svc["port"], svc["protocol"], svc["state"],
                svc["service_name"], svc["product"], svc["version"], svc["extra_info"]
            )

            # Chapter 4: match this service against known CVEs
            vuln_matches = find_matches(svc["product"], svc["version"], svc["service_name"])
            for match in vuln_matches:
                save_vulnerability(
                    scan_id, service_id,
                    match["cve_id"], match["description"], match["severity"]
                )
                logger.info(f"[Scan #{scan_id}] Vulnerability match: {match['cve_id']} on port {svc['port']}")

            if svc["state"] == "open" and is_web_port(svc["port"]):
                logger.info(f"[Scan #{scan_id}] Running WhatWeb on port {svc['port']}")
                fingerprints = run_whatweb_scan(target_ip, svc["port"])
                for fp in fingerprints:
                    save_web_fingerprint(scan_id, svc["port"], fp["plugin_name"], fp["plugin_result"])

        finish_scan(scan_id, status="completed")
        logger.info(f"[Scan #{scan_id}] Recon completed successfully")

    except Exception as e:
        logger.error(f"[Scan #{scan_id}] Recon failed: {e}")
        finish_scan(scan_id, status="failed")
        raise

    return scan_id
