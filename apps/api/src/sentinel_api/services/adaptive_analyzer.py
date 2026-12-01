"""Adaptive analysis of ingested DNS queries (moved from the v1 engine into the API).

Applies the shared pure rules (core.heuristics) to each batch:
- suspicious TLD (last label in the configured list)
- tracker keyword (label-boundary token match; AUDIT #42)
- NXDOMAIN burst: >= threshold NXDOMAIN answers for the same name within the window

Cost is O(batch): in-memory sliding windows for NXDOMAIN, and one bulk lookup each for existing
suggestions and covering blocklist entries. Dismissed/accepted suggestions and domains already
covered by a blocklist entry (exact or parent) are never (re)suggested.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.domains import candidate_parents, try_normalize
from sentinel_api.core.heuristics import match_suspicious_tld, match_tracker_keyword
from sentinel_api.models.config import AdaptiveSuggestion, BlocklistEntry, SuggestionStatus
from sentinel_api.schemas.config import AdaptiveSettings
from sentinel_api.schemas.engine import DnsAction, DnsQueryEvent

MAX_TRACKED_NAMES = 50_000
LOOKUP_CHUNK = 500


@dataclass
class _Candidate:
    hits: int = 0
    reasons: set[str] = field(default_factory=set)
    details: dict[str, Any] = field(default_factory=dict)
    first: datetime | None = None
    last: datetime | None = None

    def add(self, reason: str, ts: datetime, **details: Any) -> None:
        self.hits += 1
        self.reasons.add(reason)
        self.details.update(details)
        self.first = ts if self.first is None or ts < self.first else self.first
        self.last = ts if self.last is None or ts > self.last else self.last


class AdaptiveAnalyzer:
    def __init__(self, max_names: int = MAX_TRACKED_NAMES) -> None:
        self._nx: OrderedDict[str, deque[datetime]] = OrderedDict()
        self._max_names = max_names

    def _nx_burst(self, name: str, ts: datetime, window: timedelta, threshold: int) -> int | None:
        times = self._nx.get(name)
        if times is None:
            times = deque()
            self._nx[name] = times
            if len(self._nx) > self._max_names:
                self._nx.popitem(last=False)  # forget the least recently seen name
        else:
            self._nx.move_to_end(name)
        times.append(ts)
        cutoff = ts - window
        while times and times[0] < cutoff:
            times.popleft()
        return len(times) if len(times) >= threshold else None

    def candidates(
        self, events: Iterable[DnsQueryEvent], settings: AdaptiveSettings
    ) -> dict[str, _Candidate]:
        window = timedelta(minutes=settings.nxdomain_window_minutes)
        found: dict[str, _Candidate] = {}
        for ev in events:
            if ev.action is DnsAction.BLOCKED:
                continue  # already blocked: nothing to suggest
            domain = try_normalize(ev.qname)
            if domain is None:
                continue
            ts = ev.ts
            if ev.rcode == "NXDOMAIN":
                count = self._nx_burst(domain, ts, window, settings.nxdomain_threshold)
                if count is not None:
                    found.setdefault(domain, _Candidate()).add("nxdomainSpike", ts, nxdomain_count=count)
            tld = match_suspicious_tld(domain, settings.suspicious_tlds)
            if tld:
                found.setdefault(domain, _Candidate()).add("suspiciousTld", ts, tld=tld)
            keyword = match_tracker_keyword(domain, settings.tracker_keywords)
            if keyword:
                found.setdefault(domain, _Candidate()).add("trackerPattern", ts, keyword=keyword)
        return found

    async def apply(
        self, db: AsyncSession, events: Sequence[DnsQueryEvent], settings: AdaptiveSettings
    ) -> list[str]:
        """Upsert pending suggestions for this batch (caller commits). Returns newly created domains."""
        found = self.candidates(events, settings)
        if not found:
            return []
        domains = list(found)
        covered = await _covered_by_blocklist(db, domains)
        existing = {s.domain: s for s in await _existing_suggestions(db, domains)}
        created: list[str] = []
        now = clock.now()
        for domain, cand in found.items():
            if domain in covered:
                continue
            suggestion = existing.get(domain)
            if suggestion is not None:
                if suggestion.status is not SuggestionStatus.PENDING:
                    continue  # dismissed (ignored) or accepted: never resurrect
                suggestion.score += cand.hits
                suggestion.count += cand.hits
                suggestion.reasons = sorted(set(suggestion.reasons) | cand.reasons)
                suggestion.details = {**suggestion.details, **cand.details}
                suggestion.last_seen = max(suggestion.last_seen, cand.last or now)
                continue
            db.add(
                AdaptiveSuggestion(
                    domain=domain,
                    reasons=sorted(cand.reasons),
                    score=cand.hits,
                    count=cand.hits,
                    details=cand.details,
                    first_seen=cand.first or now,
                    last_seen=cand.last or now,
                    status=SuggestionStatus.PENDING,
                )
            )
            created.append(domain)
        return created


def _chunks(values: Sequence[str]) -> Iterable[Sequence[str]]:
    for i in range(0, len(values), LOOKUP_CHUNK):
        yield values[i : i + LOOKUP_CHUNK]


async def _covered_by_blocklist(db: AsyncSession, domains: Sequence[str]) -> set[str]:
    parents = {p: d for d in domains for p in candidate_parents(d)}
    hits: set[str] = set()
    for chunk in _chunks(list(parents)):
        hits.update(
            (await db.scalars(select(BlocklistEntry.domain).where(BlocklistEntry.domain.in_(chunk)))).all()
        )
    covered: set[str] = set()
    for domain in domains:
        if any(p in hits for p in candidate_parents(domain)):
            covered.add(domain)
    return covered


async def _existing_suggestions(db: AsyncSession, domains: Sequence[str]) -> list[AdaptiveSuggestion]:
    out: list[AdaptiveSuggestion] = []
    for chunk in _chunks(domains):
        out.extend(
            (await db.scalars(select(AdaptiveSuggestion).where(AdaptiveSuggestion.domain.in_(chunk)))).all()
        )
    return out
