"""Built-in configuration seeded by migration 0002 (the migration keeps a frozen copy; a test checks
both stay identical). `seed_defaults` applies the same data to a fresh database (used by tests)."""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.config import ConfigMeta, PolicyProfile, SafeSearchRewrite

# Google search domains: the complete list Google publishes at https://www.google.com/supported_domains
# (187 domains, fetched 2026-12-01; order as published). Migration 0003 seeds the ones 0002 lacked.
GOOGLE_DOMAINS: Final = (
    "google.com",
    "google.ad",
    "google.ae",
    "google.com.af",
    "google.com.ag",
    "google.al",
    "google.am",
    "google.co.ao",
    "google.com.ar",
    "google.as",
    "google.at",
    "google.com.au",
    "google.az",
    "google.ba",
    "google.com.bd",
    "google.be",
    "google.bf",
    "google.bg",
    "google.com.bh",
    "google.bi",
    "google.bj",
    "google.com.bn",
    "google.com.bo",
    "google.com.br",
    "google.bs",
    "google.bt",
    "google.co.bw",
    "google.by",
    "google.com.bz",
    "google.ca",
    "google.cd",
    "google.cf",
    "google.cg",
    "google.ch",
    "google.ci",
    "google.co.ck",
    "google.cl",
    "google.cm",
    "google.cn",
    "google.com.co",
    "google.co.cr",
    "google.com.cu",
    "google.cv",
    "google.com.cy",
    "google.cz",
    "google.de",
    "google.dj",
    "google.dk",
    "google.dm",
    "google.com.do",
    "google.dz",
    "google.com.ec",
    "google.ee",
    "google.com.eg",
    "google.es",
    "google.com.et",
    "google.fi",
    "google.com.fj",
    "google.fm",
    "google.fr",
    "google.ga",
    "google.ge",
    "google.gg",
    "google.com.gh",
    "google.com.gi",
    "google.gl",
    "google.gm",
    "google.gr",
    "google.com.gt",
    "google.gy",
    "google.com.hk",
    "google.hn",
    "google.hr",
    "google.ht",
    "google.hu",
    "google.co.id",
    "google.ie",
    "google.co.il",
    "google.im",
    "google.co.in",
    "google.iq",
    "google.is",
    "google.it",
    "google.je",
    "google.com.jm",
    "google.jo",
    "google.co.jp",
    "google.co.ke",
    "google.com.kh",
    "google.ki",
    "google.kg",
    "google.co.kr",
    "google.com.kw",
    "google.kz",
    "google.la",
    "google.com.lb",
    "google.li",
    "google.lk",
    "google.co.ls",
    "google.lt",
    "google.lu",
    "google.lv",
    "google.com.ly",
    "google.co.ma",
    "google.md",
    "google.me",
    "google.mg",
    "google.mk",
    "google.ml",
    "google.com.mm",
    "google.mn",
    "google.com.mt",
    "google.mu",
    "google.mv",
    "google.mw",
    "google.com.mx",
    "google.com.my",
    "google.co.mz",
    "google.com.na",
    "google.com.ng",
    "google.com.ni",
    "google.ne",
    "google.nl",
    "google.no",
    "google.com.np",
    "google.nr",
    "google.nu",
    "google.co.nz",
    "google.com.om",
    "google.com.pa",
    "google.com.pe",
    "google.com.pg",
    "google.com.ph",
    "google.com.pk",
    "google.pl",
    "google.pn",
    "google.com.pr",
    "google.ps",
    "google.pt",
    "google.com.py",
    "google.com.qa",
    "google.ro",
    "google.ru",
    "google.rw",
    "google.com.sa",
    "google.com.sb",
    "google.sc",
    "google.se",
    "google.com.sg",
    "google.sh",
    "google.si",
    "google.sk",
    "google.com.sl",
    "google.sn",
    "google.so",
    "google.sm",
    "google.sr",
    "google.st",
    "google.com.sv",
    "google.td",
    "google.tg",
    "google.co.th",
    "google.com.tj",
    "google.tl",
    "google.tm",
    "google.tn",
    "google.to",
    "google.com.tr",
    "google.tt",
    "google.com.tw",
    "google.co.tz",
    "google.com.ua",
    "google.co.ug",
    "google.co.uk",
    "google.com.uy",
    "google.co.uz",
    "google.com.vc",
    "google.co.ve",
    "google.co.vi",
    "google.com.vn",
    "google.vu",
    "google.ws",
    "google.rs",
    "google.co.za",
    "google.co.zm",
    "google.co.zw",
    "google.cat",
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
