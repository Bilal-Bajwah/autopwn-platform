"""Target input handling: parses and validates IP addresses, hostnames and URLs into Target objects."""

import socket
import ipaddress
import re
from urllib.parse import urlparse
from dataclasses import dataclass, field, asdict
from typing import Optional, List


@dataclass
class Target:
    original_input: str
    type: str
    hostname: Optional[str] = None
    resolved_ip: Optional[str] = None
    scheme: Optional[str] = None
    port: Optional[int] = None
    path: Optional[str] = None
    query: Optional[str] = None
    ports: List[int] = field(default_factory=list)
    network: Optional[str] = None

    def to_dict(self):
        return asdict(self)


def parse_ports(port_str):
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                start, end = part.split("-")
                start, end = int(start), int(end)
                if start < 1 or end > 65535 or start > end:
                    raise ValueError
                ports.update(range(start, end + 1))
            except ValueError:
                raise ValueError(f"Invalid port range: {part}")
        else:
            try:
                p = int(part)
                if p < 1 or p > 65535:
                    raise ValueError
                ports.add(p)
            except ValueError:
                raise ValueError(f"Invalid port: {part}")
    return sorted(ports)


def split_host_port(raw_input):
    if raw_input.startswith("["):
        match = re.match(r"^\[([^\]]+)\](?::(.+))?$", raw_input)
        if match:
            host = match.group(1)
            port_str = match.group(2)
            ports = parse_ports(port_str) if port_str else []
            return host, ports

    if raw_input.count(":") == 1:
        host, port_str = raw_input.split(":")
        try:
            ports = parse_ports(port_str)
            return host, ports
        except ValueError:
            return raw_input, []

    return raw_input, []


def load_targets_from_file(filepath):
    targets = []
    try:
        with open(filepath, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                targets.append(line)
    except FileNotFoundError:
        raise ValueError(f"File not found: {filepath}")
    return targets


def normalize_target(raw_input):
    raw_input = raw_input.strip()

    if not raw_input:
        raise ValueError("Target input cannot be empty.")

    host_part, ports = split_host_port(raw_input)

    if host_part.startswith("http://") or host_part.startswith("https://"):
        parsed = urlparse(host_part)
        hostname = parsed.hostname
        if not hostname:
            raise ValueError("Could not extract a hostname from the URL: " + raw_input)
        try:
            resolved_ip = socket.gethostbyname(hostname)
        except socket.gaierror:
            raise ValueError(f"Could not resolve domain: {hostname}")
        return Target(
            original_input=raw_input,
            type="url",
            hostname=hostname,
            resolved_ip=resolved_ip,
            scheme=parsed.scheme,
            port=parsed.port,
            path=parsed.path or None,
            query=parsed.query or None,
            ports=ports or ([parsed.port] if parsed.port else []),
        )

    if "/" in host_part:
        try:
            network = ipaddress.ip_network(host_part, strict=False)
            return Target(
                original_input=raw_input,
                type="cidr",
                network=str(network),
                resolved_ip=None,
                ports=ports,
            )
        except ValueError:
            raise ValueError(f"Invalid CIDR range: {host_part}")

    try:
        ip_obj = ipaddress.ip_address(host_part)
        return Target(
            original_input=raw_input,
            type="ip",
            hostname=None,
            resolved_ip=str(ip_obj),
            ports=ports,
        )
    except ValueError:
        pass

    domain_pattern = re.compile(
        r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    )
    if domain_pattern.match(host_part):
        try:
            resolved_ip = socket.gethostbyname(host_part)
        except socket.gaierror:
            raise ValueError(f"Could not resolve domain: {host_part}")
        return Target(
            original_input=raw_input,
            type="domain",
            hostname=host_part,
            resolved_ip=resolved_ip,
            ports=ports,
        )

    raise ValueError(
        f"'{raw_input}' is not a valid IP address, CIDR range, domain or URL."
    )
