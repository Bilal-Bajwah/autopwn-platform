"""Nmap version-detection scan (-sV) that returns the discovered ports and services."""

import logging
import time

import nmap

logger = logging.getLogger(__name__)

# Nmap reports "tcpwrapped" when the TCP handshake completes but the remote
# side closes the connection without sending any data. When most open ports
# look like that, service detection failed (target overloaded, connection
# limiting, ...) and the result must not be trusted as "nothing found".
_UNIDENTIFIED = ("", "tcpwrapped", "unknown")
RETRY_DELAY_SECONDS = 10


def _is_identified(entry):
    return str(entry.get("service_name") or "").strip().lower() not in _UNIDENTIFIED


def _parse_results(scanner, target_ip):
    results = []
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


def _is_degraded(results):
    opened = [r for r in results if r.get("state") == "open"]
    if len(opened) < 3:
        return False
    bad = sum(1 for r in opened if not _is_identified(r))
    return bad * 2 >= len(opened)


def _retry_service_detection(target_ip, first):
    """Re-run -sV politely (-T2) on the open ports only and merge the result."""
    open_ports = sorted({str(r["port"]) for r in first if r.get("state") == "open"},
                        key=int)
    unidentified = sum(1 for r in first if not _is_identified(r))
    logger.warning(
        "Nmap could not identify %d of %d services on %s (tcpwrapped/unknown). "
        "Retrying service detection at -T2 in %ds.",
        unidentified, len(first), target_ip, RETRY_DELAY_SECONDS)
    time.sleep(RETRY_DELAY_SECONDS)

    scanner = nmap.PortScanner()
    try:
        scanner.scan(
            hosts=target_ip,
            arguments=f"-sV -T2 -Pn --version-intensity 7 -p {','.join(open_ports)}")
    except nmap.PortScannerError as e:
        logger.warning("Nmap retry failed (%s); keeping the first result.", e)
        return first
    if target_ip not in scanner.all_hosts():
        logger.warning("Nmap retry returned no host data; keeping the first result.")
        return first

    merged = {(r["port"], r["protocol"]): r for r in first}
    upgraded = 0
    for r in _parse_results(scanner, target_ip):
        key = (r["port"], r["protocol"])
        old = merged.get(key)
        if old is None or (_is_identified(r) and not _is_identified(old)):
            merged[key] = r
            upgraded += 1
    if upgraded:
        logger.info("Nmap retry improved %d service(s) on %s.", upgraded, target_ip)
    else:
        logger.warning("Nmap retry did not improve detection on %s.", target_ip)
    return sorted(merged.values(), key=lambda r: (r["protocol"], r["port"]))


def run_nmap_scan(target_ip, top_ports=1000, timing="-T4", retry_degraded=True):
    """
    Runs an Nmap version-detection scan (-sV) against target_ip.
    Returns a list of dicts, one per discovered port/service.
    If most open ports could not be identified, detection is retried once at
    a politer timing on those ports (disable with retry_degraded=False).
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

    if target_ip not in scanner.all_hosts():
        logger.warning(f"Nmap returned no host data for {target_ip}; retrying without "
                       f"ping (-Pn) in case a firewall blocks host discovery")
        scanner = nmap.PortScanner()
        try:
            scanner.scan(
                hosts=target_ip,
                arguments=f"-sV -Pn {timing} --top-ports {top_ports}"
            )
        except nmap.PortScannerError as e:
            raise RuntimeError(f"Nmap scan failed: {e}")
        if target_ip not in scanner.all_hosts():
            logger.warning(f"Nmap returned no host data for {target_ip} even with -Pn (host is down)")
            return []
        results = [r for r in _parse_results(scanner, target_ip) if r.get("state") == "open"]
        if not results:
            logger.warning(f"{target_ip}: no open ports found even with -Pn")
        return results

    results = _parse_results(scanner, target_ip)
    if retry_degraded and _is_degraded(results):
        results = _retry_service_detection(target_ip, results)
    return results


if __name__ == "__main__":
    print("[+] ./scanner/nmap_scan.py loaded successfully")
    print("Available functions/classes:", [x for x in dir() if not x.startswith("_")])
