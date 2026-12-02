"""Client IP resolution. X-Forwarded-For is honored only when the direct peer is a trusted proxy."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from sentinel_api.core.config import IPNetwork


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    value = value.strip()
    if value.startswith("[") and "]" in value:  # [v6]:port
        value = value[1 : value.index("]")]
    elif value.count(":") == 1 and "." in value:  # v4:port
        value = value.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_trusted(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, trusted: Sequence[IPNetwork]) -> bool:
    return any(ip in net for net in trusted)


def resolve_client_ip(peer: str | None, forwarded_for: str | None, trusted: Sequence[IPNetwork]) -> str:
    """Return the client IP for auditing and rate limiting.

    - Default: the TCP peer address (request.client.host).
    - If the peer is a trusted proxy and X-Forwarded-For is present, walk the header from right to
      left, skipping trusted proxies, and return the first untrusted address. Anything a client puts
      at the left of the header is ignored unless every hop to its right is trusted.
    """
    peer_ip = _parse_ip(peer) if peer else None
    if peer_ip is None:
        return peer or "unknown"
    if not forwarded_for or not trusted or not _is_trusted(peer_ip, trusted):
        return str(peer_ip)

    hops = [h for h in (part.strip() for part in forwarded_for.split(",")) if h]
    for hop in reversed(hops):
        hop_ip = _parse_ip(hop)
        if hop_ip is None:
            break  # malformed entry: stop trusting the chain
        if not _is_trusted(hop_ip, trusted):
            return str(hop_ip)
    return str(peer_ip)


def is_trusted_peer(peer: str | None, trusted: Sequence[IPNetwork]) -> bool:
    peer_ip = _parse_ip(peer) if peer else None
    return peer_ip is not None and _is_trusted(peer_ip, trusted)


def forwarded_https(peer: str | None, forwarded_proto: str | None, trusted: Sequence[IPNetwork]) -> bool:
    """True when a trusted proxy (the engine's HTTPS gateway) says the client connection was HTTPS.

    The closest proxy's value (the last one in the header) counts; clients cannot set it because an
    untrusted peer's header is ignored.
    """
    if not forwarded_proto or not is_trusted_peer(peer, trusted):
        return False
    return forwarded_proto.split(",")[-1].strip().lower() == "https"
