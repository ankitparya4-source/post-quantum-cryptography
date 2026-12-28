"""Strict SSRF guard for TLS and JWKS scanners (Gate 1 #16, TRD §6).

Controls:
- Scheme whitelist (`https` only).
- Port whitelist (default: 443, 8443, 8444 from policy.yaml).
- Explicit self-scan allowlist (`localhost:8443`, `localhost:8444`, `caddy:8443`, `caddy:8444`).
- Resolves DNS once, rejects loopback/private/link-local/metadata/multicast/reserved IPs,
  and returns a pinned IP address to prevent DNS rebinding TOCTOU.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlparse

from app.scanner.domain import SSRFBlockedError

DEFAULT_ALLOWED_PORTS = frozenset({443, 8443, 8444})
DEFAULT_SELF_SCAN_ALLOWLIST = frozenset(
    {"localhost:8443", "localhost:8444", "caddy:8443", "caddy:8444"}
)

ResolverFn = Callable[[str, int], list[str]]


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    scheme: str
    hostname: str
    port: int
    pinned_ip: str
    path: str
    is_self_scan: bool


def _default_resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
        ip_str = str(ip)
    if ip.is_loopback:
        return True
    if ip.is_private:
        return True
    if ip.is_link_local:
        return True
    if ip.is_multicast:
        return True
    if ip.is_reserved:
        return True
    if ip.is_unspecified:
        return True
    # Explicit cloud metadata check (redundant with link-local but defense in depth)
    if ip_str == "169.254.169.254":
        return True
    return False


def validate_scan_target(
    raw_target: str,
    *,
    allowed_ports: frozenset[int] = DEFAULT_ALLOWED_PORTS,
    self_scan_allowlist: frozenset[str] = DEFAULT_SELF_SCAN_ALLOWLIST,
    resolver: ResolverFn = _default_resolve,
) -> ValidatedTarget:
    target = raw_target.strip()
    if not target:
        raise SSRFBlockedError("Target URL or host cannot be empty")

    # Normalize bare host:port for TLS targets into https:// for uniform parsing
    if "://" not in target:
        target = f"https://{target}"

    parsed = urlparse(target)
    if parsed.scheme != "https":
        raise SSRFBlockedError(f"Disallowed scheme {parsed.scheme!r}; only https is permitted")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URL credentials are not allowed in scan targets")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("Missing hostname in scan target")

    port = parsed.port if parsed.port is not None else 443
    if port not in allowed_ports:
        raise SSRFBlockedError(f"Port {port} is not in allowlist {sorted(allowed_ports)}")

    host_port = f"{hostname}:{port}"
    if host_port in self_scan_allowlist:
        return ValidatedTarget(
            scheme="https",
            hostname=hostname,
            port=port,
            pinned_ip="127.0.0.1" if hostname == "localhost" else hostname,
            path=parsed.path or "/",
            is_self_scan=True,
        )

    # Reject literal forbidden IPs immediately before DNS resolution
    try:
        ipaddress.ip_address(hostname)
        if _is_forbidden_ip(hostname):
            raise SSRFBlockedError(f"Target IP {hostname} is private, loopback, or reserved")
        return ValidatedTarget(
            scheme="https",
            hostname=hostname,
            port=port,
            pinned_ip=hostname,
            path=parsed.path or "/",
            is_self_scan=False,
        )
    except ValueError:
        pass

    # Block obvious localhost aliases even if DNS resolution is mocked or weird
    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".local"):
        raise SSRFBlockedError(f"Hostname {hostname!r} is not allowed unless explicitly allowlisted")

    try:
        resolved_ips = resolver(hostname, port)
    except Exception as exc:
        raise SSRFBlockedError(f"Failed to resolve target host {hostname!r}: {exc}") from exc

    if not resolved_ips:
        raise SSRFBlockedError(f"Target host {hostname!r} did not resolve to any IP address")

    for ip_str in resolved_ips:
        if _is_forbidden_ip(ip_str):
            raise SSRFBlockedError(
                f"Target host {hostname!r} resolved to forbidden IP {ip_str}"
            )

    return ValidatedTarget(
        scheme="https",
        hostname=hostname,
        port=port,
        pinned_ip=resolved_ips[0],
        path=parsed.path or "/",
        is_self_scan=False,
    )
