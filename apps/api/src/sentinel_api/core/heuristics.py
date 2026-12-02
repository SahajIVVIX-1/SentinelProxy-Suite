"""Adaptive-blocking heuristics (pure; the engine reuses the same rules from Step 4c).

Tracker keywords match whole *tokens*: domain labels further split on '-'. So the keyword
"ads" matches `ads.example.com` and `my-ads.example.com`, but not `downloads.example.com`
or `uploads.example.com` (fixes AUDIT #42, where v1 used a raw substring test).
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Iterable
from datetime import datetime, timedelta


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


MAX_TRACKED_NAMES = 50_000


class NxBurstWindow:
    """NXDOMAIN burst detection: per name, a sliding window of answer times.

    `hit` records one NXDOMAIN for `name` at `ts` and returns the number of hits inside
    [ts - window, ts] when that reaches `threshold`, else None. At most `max_names` names are
    tracked; the least recently seen name is forgotten first (bounded memory, AUDIT #44/#45).
    """

    def __init__(self, max_names: int = MAX_TRACKED_NAMES) -> None:
        self._times: OrderedDict[str, deque[datetime]] = OrderedDict()
        self._max_names = max_names

    def __len__(self) -> int:
        return len(self._times)

    def hit(self, name: str, ts: datetime, window: timedelta, threshold: int) -> int | None:
        times = self._times.get(name)
        if times is None:
            times = deque()
            self._times[name] = times
            if len(self._times) > self._max_names:
                self._times.popitem(last=False)
        else:
            self._times.move_to_end(name)
        times.append(ts)
        cutoff = ts - window
        while times and times[0] < cutoff:
            times.popleft()
        return len(times) if len(times) >= threshold else None
