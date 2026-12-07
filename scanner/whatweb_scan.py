"""WhatWeb technology fingerprinting for discovered web ports."""

import subprocess
import json
import logging

logger = logging.getLogger(__name__)

WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}


def is_web_port(port, target_ip=None, timeout=2):
    """True for known web ports, or (when target_ip is given) any port that
    actually answers an HTTP/HTTPS request. This catches custom app ports
    (3000, 5000, etc.) that nmap sometimes misidentifies by service name."""
    if port in WEB_PORTS:
        return True
    if target_ip is None:
        return False
    for scheme in ("http", "https"):
        try:
            import requests
            requests.get(f"{scheme}://{target_ip}:{port}/",
                         timeout=timeout, verify=False)
            return True
        except Exception:
            continue
    return False


def run_whatweb_scan(target_ip, port, timeout=30):
    """
    Runs WhatWeb against a specific host:port and returns a list of
    {plugin_name, plugin_result} dicts. Returns [] on any failure
    (never raises — recon should continue even if fingerprinting fails).
    """
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{target_ip}:{port}"

    try:
        proc = subprocess.run(
            ["whatweb", "--log-json=-", "--no-errors", url],
            capture_output=True,
            text=True,
            timeout=timeout
        )
    except subprocess.TimeoutExpired:
        logger.warning(f"WhatWeb timed out on {url}")
        return []
    except FileNotFoundError:
        logger.error("whatweb binary not found on system")
        return []

    json_lines = [line for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    if not json_lines:
        return []

    try:
        data = json.loads(json_lines[0])
    except json.JSONDecodeError:
        logger.warning(f"Could not parse WhatWeb JSON output for {url}")
        return []

    plugins = data.get("plugins", {})
    parsed = []
    for plugin_name, plugin_data in plugins.items():
        parsed.append({
            "plugin_name": plugin_name,
            "plugin_result": json.dumps(plugin_data)
        })

    return parsed


if __name__ == "__main__":
    print("[+] ./scanner/whatweb_scan.py loaded successfully")
    print("Available functions/classes:", [x for x in dir() if not x.startswith("_")])
