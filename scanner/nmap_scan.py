import nmap
import logging

logger = logging.getLogger(__name__)


def run_nmap_scan(target_ip, top_ports=1000, timing="-T4"):
    """
    Runs an Nmap version-detection scan (-sV) against target_ip.
    Returns a list of dicts, one per discovered port/service.
    Raises RuntimeError on scan failure.
    """
    scanner = nmap.PortScanner()

    try:
        scanner.scan(
            hosts=target_ip,
            arguments=f"-sV {timing} --top-ports {top_ports}"
        )
    except nmap.PortScannerError as e:
        raise RuntimeError(f"Nmap scan failed: {e}")

    results = []

    if target_ip not in scanner.all_hosts():
        logger.warning(f"Nmap returned no host data for {target_ip} (host may be down)")
        return results

    for proto in scanner[target_ip].all_protocols():
        ports = scanner[target_ip][proto].keys()
        for port in sorted(ports):
            entry = scanner[target_ip][proto][port]
            results.append({
                "port": port,
                "protocol": proto,
                "state": entry.get("state", "unknown"),
                "service_name": entry.get("name", ""),
                "product": entry.get("product", ""),
                "version": entry.get("version", ""),
                "extra_info": entry.get("extrainfo", ""),
            })

    return results
