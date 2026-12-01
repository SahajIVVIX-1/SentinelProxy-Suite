"""Adaptive-blocking heuristics (pure; the engine reuses the same rules from Step 4c).

Tracker keywords match whole *tokens*: domain labels further split on '-'. So the keyword
"ads" matches `ads.example.com` and `my-ads.example.com`, but not `downloads.example.com`
or `uploads.example.com` (fixes AUDIT #42, where v1 used a raw substring test).
"""

from __future__ import annotations

from collections.abc import Iterable


def domain_tokens(domain: str) -> set[str]:
    tokens: set[str] = set()
    for label in domain.lower().strip(".").split("."):
        tokens.update(part for part in label.split("-") if part)
    return tokens


def match_tracker_keyword(domain: str, keywords: Iterable[str]) -> str | None:
    """Return the first keyword that equals a token of `domain`, else None."""
    tokens = domain_tokens(domain)
    for keyword in keywords:
        k = keyword.strip().lower()
        if k and k in tokens:
            return k
    return None


def normalize_tld(tld: str) -> str:
    return tld.strip().lower().lstrip(".")


def match_suspicious_tld(domain: str, tlds: Iterable[str]) -> str | None:
    """Return the matching TLD (without leading dot) if the domain's last label is in `tlds`."""
    last = domain.lower().strip(".").rsplit(".", 1)[-1]
    for tld in tlds:
        if normalize_tld(tld) == last:
            return normalize_tld(tld)
    return None
