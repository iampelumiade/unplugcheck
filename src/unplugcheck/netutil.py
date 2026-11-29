"""Helpers for URLs and host classification. No network access happens here."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_URL_RE = re.compile(r"https?://[^\s;,'\"<>]+", re.IGNORECASE)

_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".localdomain")


def find_urls(text: str) -> list[str]:
    """Return http(s) URLs found in a configuration value, in order."""
    return _URL_RE.findall(text or "")


def safe_url(url: str) -> str:
    """Reduce a URL to scheme://host[:port]/path, dropping credentials, query and fragment."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[unparseable URL]"
    host = parts.hostname or ""
    port = f":{parts.port}" if _port(parts) else ""
    path = parts.path or ""
    return f"{parts.scheme}://{host}{port}{path}"


def _port(parts) -> int | None:
    try:
        return parts.port
    except ValueError:
        return None


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def is_local_host(host: str) -> bool:
    """True when a host name or address is loopback, private, link-local or a
    single-label name (for example a Docker Compose service name)."""
    host = (host or "").lower().strip("[]").rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False
