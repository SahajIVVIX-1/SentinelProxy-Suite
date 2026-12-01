"""Safe download of blocklist URLs (SSRF guard).

- http/https only, no credentials in the URL
- the host is resolved first; every resolved address must be public (no loopback, private,
  link-local, multicast, reserved, unspecified, CGNAT, ...)
- the connection is pinned to the vetted IP (Host header + TLS SNI keep the original name),
  so DNS rebinding between check and connect is not possible
- each redirect hop is re-validated (max 3), the body is streamed with a hard size cap,
  and the whole request has a timeout
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from pathlib import Path

import httpx

MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
TIMEOUT_SECONDS = 30.0
MAX_REDIRECTS = 3

Resolver = Callable[[str, int], Awaitable[list[str]]]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class FetchError(Exception):
    """A user-facing reason the download was refused or failed."""


async def default_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def is_public_ip(ip: IPAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global) and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _validate_url(url: httpx.URL) -> None:
    if url.scheme not in ("http", "https"):
        raise FetchError("only http and https URLs are allowed")
    if not url.host:
        raise FetchError("URL has no host")
    if url.userinfo:
        raise FetchError("credentials in URLs are not allowed")


async def _pick_public_ip(host: str, port: int, resolver: Resolver) -> str:
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        candidates = [str(literal)]
    else:
        try:
            candidates = await resolver(host, port)
        except OSError as exc:
            raise FetchError(f"cannot resolve {host}") from exc
    if not candidates:
        raise FetchError(f"cannot resolve {host}")
    for raw in candidates:
        if not is_public_ip(ipaddress.ip_address(raw)):
            raise FetchError(f"refusing {host}: it resolves to a non-public address ({raw})")
    return candidates[0]


async def download(
    url: str,
    dest: Path,
    *,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout_seconds: float = TIMEOUT_SECONDS,
    resolver: Resolver = default_resolver,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """Download `url` into `dest`. Returns the number of bytes written. Raises FetchError."""
    current = httpx.URL(url)
    async with httpx.AsyncClient(
        transport=transport, timeout=timeout_seconds, follow_redirects=False, trust_env=False
    ) as client:
        for _hop in range(MAX_REDIRECTS + 1):
            _validate_url(current)
            host = current.host
            port = current.port or (443 if current.scheme == "https" else 80)
            ip = await _pick_public_ip(host, port, resolver)
            pinned = current.copy_with(host=ip)
            headers = {
                "Host": host if current.port is None else f"{host}:{current.port}",
                "Accept": "text/plain, */*",
            }
            extensions = {"sni_hostname": host} if current.scheme == "https" else {}
            try:
                async with client.stream("GET", pinned, headers=headers, extensions=extensions) as response:
                    if response.is_redirect:
                        location = response.headers.get("location")
                        if not location:
                            raise FetchError("redirect without Location header")
                        current = current.join(location)
                        continue
                    if response.status_code != 200:
                        raise FetchError(f"HTTP {response.status_code} from {host}")
                    declared = response.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > max_bytes:
                        raise FetchError(f"download larger than {max_bytes} bytes")
                    written = 0
                    with dest.open("wb") as out:
                        async for chunk in response.aiter_bytes():
                            written += len(chunk)
                            if written > max_bytes:
                                raise FetchError(f"download larger than {max_bytes} bytes")
                            out.write(chunk)
                    return written
            except httpx.TimeoutException as exc:
                raise FetchError(f"timed out after {timeout_seconds:.0f}s") from exc
            except httpx.HTTPError as exc:
                raise FetchError(f"download failed: {type(exc).__name__}") from exc
        raise FetchError(f"too many redirects (max {MAX_REDIRECTS})")
