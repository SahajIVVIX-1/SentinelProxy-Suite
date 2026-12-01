"""Domain normalization/validation and blocklist file parsing (pure functions, shared rules).

Semantics (documented in docs/architecture.md): a blocklist entry `example.com` blocks
`example.com` and every subdomain (`a.example.com`, `a.b.example.com`), never siblings or
look-alikes (`badexample.com`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from enum import StrEnum

import idna

MAX_DOMAIN_LENGTH = 253
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HOSTS_SINKHOLES = frozenset(
    {
        "0.0.0.0",  # noqa: S104 - hosts-file sinkhole marker, not a bind
        "127.0.0.1",
        "::",
        "::1",
        "0",
        "255.255.255.255",
    }
)
_HOSTS_LOCAL_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"}
)


class ListFormat(StrEnum):
    HOSTS = "hosts"  # "0.0.0.0 example.com"
    DOMAINS = "domains"  # "example.com"
    ADBLOCK = "adblock"  # "||example.com^"


class InvalidDomainError(ValueError):
    pass


def normalize_domain(raw: str) -> str:
    """Return the canonical ASCII (punycode) lower-case form, or raise InvalidDomainError.

    Accepts a leading "*." or "." (subdomain wildcard; equivalent because entries cover subdomains)
    and a trailing root dot. Rejects IP addresses, single labels, invalid labels and over-long names.
    """
    if not isinstance(raw, str):
        raise InvalidDomainError("domain must be a string")
    value = raw.strip().lower()
    if value.startswith("*."):
        value = value[2:]
    elif value.startswith("."):
        value = value[1:]
    if value.endswith("."):
        value = value[:-1]
    if not value:
        raise InvalidDomainError("empty domain")
    if any(ch.isspace() for ch in value) or "/" in value or ":" in value or "@" in value:
        raise InvalidDomainError("domain must be a bare host name (no scheme, path, port or spaces)")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise InvalidDomainError("IP addresses are not domains")

    if not value.isascii():
        try:
            value = idna.encode(value, uts46=True).decode("ascii")
        except idna.IDNAError as exc:
            raise InvalidDomainError(f"invalid internationalized domain: {exc}") from exc

    if len(value) > MAX_DOMAIN_LENGTH:
        raise InvalidDomainError(f"domain longer than {MAX_DOMAIN_LENGTH} characters")
    labels = value.split(".")
    if len(labels) < 2:
        raise InvalidDomainError("domain needs at least two labels (e.g. example.com)")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise InvalidDomainError(f"invalid label {label!r}")
    if labels[-1].isdigit():
        raise InvalidDomainError("top-level domain cannot be numeric")
    return value


def try_normalize(raw: str) -> str | None:
    try:
        return normalize_domain(raw)
    except InvalidDomainError:
        return None


def covers(entry: str, host: str) -> bool:
    """True if blocklist entry `entry` blocks `host` (same domain or a subdomain of it)."""
    return host == entry or host.endswith("." + entry)


def candidate_parents(host: str) -> list[str]:
    """host and its parent domains ("a.b.example.com" -> [a.b.example.com, b.example.com, example.com])."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _strip_comment(line: str) -> str:
    for marker in ("#",):
        idx = line.find(marker)
        if idx >= 0:
            line = line[:idx]
    return line.strip()


def extract_candidate(line: str, fmt: ListFormat) -> str | None:
    """Pull the domain-ish token out of one list line (None for blank/comment/irrelevant lines)."""
    raw = line.strip()
    if not raw or raw.startswith(("#", "!", "[")):
        return None
    if fmt is ListFormat.ADBLOCK:
        if raw.startswith("@@"):  # exception rule: never a block
            return None
        if not raw.startswith("||"):
            return None
        body = raw[2:]
        end = len(body)
        for stop in ("^", "/", "$", "*", "|"):
            pos = body.find(stop)
            if pos >= 0:
                end = min(end, pos)
        if "$" in raw:  # rules with options (third-party, domain=...) are not plain host blocks
            return None
        return body[:end] or None
    text = _strip_comment(raw)
    if not text:
        return None
    if fmt is ListFormat.HOSTS:
        parts = text.split()
        if len(parts) < 2 or parts[0] not in _HOSTS_SINKHOLES:
            return None
        name = parts[1]
        return None if name in _HOSTS_LOCAL_NAMES else name
    return text.split()[0]


def parse_lines(lines: Iterable[str], fmt: ListFormat) -> Iterator[tuple[str | None, str]]:
    """Yield (normalized_domain_or_None, raw_candidate) for every candidate line.

    Lines that are blank/comments/non-block rules are skipped silently; candidates that fail
    validation are yielded with None so callers can count and report them.
    """
    for line in lines:
        candidate = extract_candidate(line, fmt)
        if candidate is None:
            continue
        yield try_normalize(candidate), candidate
