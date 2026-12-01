"""Built-in configuration seeded by migration 0002 (the migration keeps a frozen copy; a test checks
both stay identical). `seed_defaults` applies the same data to a fresh database (used by tests)."""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.config import ConfigMeta, PolicyProfile, SafeSearchRewrite

# Google search domains: Google publishes the full list at https://www.google.com/supported_domains.
# These are the most used ones (including India); add more as custom rewrites if needed.
GOOGLE_DOMAINS: Final = (
    "google.com",
    "google.co.in",
    "google.co.uk",
    "google.ca",
    "google.com.au",
    "google.co.nz",
    "google.ie",
    "google.de",
    "google.fr",
    "google.es",
    "google.it",
    "google.nl",
    "google.be",
    "google.ch",
    "google.at",
    "google.se",
    "google.no",
    "google.dk",
    "google.fi",
    "google.pl",
    "google.pt",
    "google.cz",
    "google.gr",
    "google.ro",
    "google.hu",
    "google.ru",
    "google.com.ua",
    "google.com.tr",
    "google.co.il",
    "google.ae",
    "google.com.sa",
    "google.com.eg",
    "google.co.za",
    "google.com.br",
    "google.com.mx",
    "google.com.ar",
    "google.co.jp",
    "google.co.kr",
    "google.com.sg",
    "google.com.hk",
    "google.com.tw",
    "google.co.id",
    "google.com.my",
    "google.com.ph",
    "google.co.th",
    "google.com.vn",
    "google.com.pk",
    "google.com.bd",
    "google.lk",
    "google.com.np",
)
YOUTUBE_HOSTS: Final = (  # per Google's "restrict YouTube content" guidance, plus the bare domain
    "youtube.com",
    "www.youtube.com",
    "m.youtube.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "www.youtube-nocookie.com",
)


def safesearch_rewrites() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for domain in GOOGLE_DOMAINS:
        for host in (domain, f"www.{domain}"):
            rows.append(
                {"host": host, "target": "forcesafesearch.google.com", "comment": "Google SafeSearch"}
            )
    rows += [
        {"host": h, "target": "restrict.youtube.com", "comment": "YouTube Restricted Mode"}
        for h in YOUTUBE_HOSTS
    ]
    rows += [
        {"host": h, "target": "strict.bing.com", "comment": "Bing SafeSearch"}
        for h in ("bing.com", "www.bing.com")
    ]
    rows += [
        {"host": h, "target": "safe.duckduckgo.com", "comment": "DuckDuckGo safe search"}
        for h in ("duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com")
    ]
    for row in rows:
        row.update(enabled=True, builtin=True)
    return rows


# v1 defaults (AUDIT 7.6): kids/guest/work; out-of-schedule = block; no schedule = always allowed.
BUILTIN_PROFILES: Final[tuple[dict[str, Any], ...]] = (
    {
        "name": "kids",
        "description": "SafeSearch, trackers and suspicious TLDs blocked",
        "safe_search": True,
        "block_trackers": True,
        "block_suspicious_tlds": True,
    },
    {
        "name": "guest",
        "description": "Trackers and suspicious TLDs blocked",
        "safe_search": False,
        "block_trackers": True,
        "block_suspicious_tlds": True,
    },
    {
        "name": "work",
        "description": "No extra filtering",
        "safe_search": False,
        "block_trackers": False,
        "block_suspicious_tlds": False,
    },
)
PROFILE_COMMON: Final[dict[str, Any]] = {
    "builtin": True,
    "blocked_categories": [],
    "blocked_domains": [],
    "schedule": {},
    "timezone": "Asia/Kolkata",
    "out_of_schedule_action": "block",
}


async def seed_defaults(db: AsyncSession) -> None:
    """Idempotently insert config_meta, built-in profiles and SafeSearch rewrites."""
    if await db.get(ConfigMeta, 1) is None:
        db.add(ConfigMeta(id=1, version=1))
    existing_profiles = set((await db.scalars(select(PolicyProfile.name))).all())
    for profile in BUILTIN_PROFILES:
        if profile["name"] not in existing_profiles:
            db.add(PolicyProfile(**profile, **PROFILE_COMMON))
    existing_hosts = set((await db.scalars(select(SafeSearchRewrite.host))).all())
    for row in safesearch_rewrites():
        if row["host"] not in existing_hosts:
            db.add(SafeSearchRewrite(**row))
    await db.commit()
