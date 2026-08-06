from __future__ import annotations
import ipaddress
import socket
import re
from urllib.parse import urlparse

# Blocked patterns regardless of IP resolution
_BLOCKED_HOSTNAMES = {
    "169.254.169.254",       # AWS/GCP metadata
    "metadata.google.internal",
    "metadata.google",
    "instance-data",         # OpenStack
    "169.254.170.2",         # ECS metadata
    "fd00:ec2::254",         # IPv6 metadata
}

_BLOCKED_HOSTNAME_PATTERNS = [
    re.compile(r".*\.internal$", re.I),
    re.compile(r".*\.local$", re.I),
    re.compile(r".*\.corp$", re.I),
    re.compile(r"localhost$", re.I),
]

_BLOCKED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),         # IPv6 link-local
    ipaddress.ip_network("100.64.0.0/10"),     # Carrier-grade NAT
]


class SSRFError(Exception):
    pass


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _BLOCKED_NETWORKS)
    except ValueError:
        return True  # unparseable → block


def validate_url(url: str, *, force: bool = False) -> str:
    """
    Validate URL is safe to fetch. Raises SSRFError if blocked.
    Returns normalized URL.
    force=True bypasses check (for --authorized --force only).
    """
    if force:
        return url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise SSRFError(f"Blocked scheme: {parsed.scheme!r} in {url!r}")

    host = parsed.hostname or ""
    if not host:
        raise SSRFError(f"No host in URL: {url!r}")

    # Direct IP check
    try:
        addr = ipaddress.ip_address(host)
        if _is_blocked_ip(str(addr)):
            raise SSRFError(f"Blocked IP {host} in {url!r}")
    except ValueError:
        pass  # Not an IP literal — resolve below

    # Hostname pattern check
    if host in _BLOCKED_HOSTNAMES:
        raise SSRFError(f"Blocked hostname {host!r}")
    for pat in _BLOCKED_HOSTNAME_PATTERNS:
        if pat.match(host):
            raise SSRFError(f"Blocked hostname pattern {host!r}")

    # DNS resolution check
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for info in infos:
            resolved_ip = info[4][0]
            if _is_blocked_ip(resolved_ip):
                raise SSRFError(f"Resolved {host!r} → {resolved_ip} (blocked RFC1918/metadata)")
    except SSRFError:
        raise
    except (socket.gaierror, OSError):
        pass  # DNS failure — let fetcher handle it

    return url


def validate_redirect(url: str, *, force: bool = False) -> str:
    """Same as validate_url — call after every redirect hop."""
    return validate_url(url, force=force)
