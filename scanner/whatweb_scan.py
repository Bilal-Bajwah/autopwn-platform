import subprocess
import json
import logging

logger = logging.getLogger(__name__)

WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}


def is_web_port(port):
    return port in WEB_PORTS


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
