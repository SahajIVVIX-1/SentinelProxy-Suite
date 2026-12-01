"""Small in-memory sliding-window rate limiter for expensive admin actions (e.g. upstream tests).

Per-process by design: these limits protect the host from accidental hammering, not a security
boundary (login rate limiting is persisted in the database).
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Hashable
from datetime import timedelta

from sentinel_api.core.clock import clock


class SlidingWindowLimiter:
    def __init__(self, limit: int, window: timedelta) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[Hashable, deque[float]] = defaultdict(deque)

    def hit(self, key: Hashable) -> int | None:
        """Record a hit. Returns None when allowed, else the seconds to wait."""
        now = clock.now().timestamp()
        hits = self._hits[key]
        cutoff = now - self.window.total_seconds()
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= self.limit:
            return max(1, int(hits[0] - cutoff) + 1)
        hits.append(now)
        return None
