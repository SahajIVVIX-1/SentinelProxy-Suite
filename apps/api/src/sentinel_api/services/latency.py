"""Latency histogram buckets (ms) and percentile interpolation shared by ingest, rollups and stats."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Mapping
from typing import Final

# Upper bounds (inclusive) in ms. The last bucket catches everything up to the 600 s event limit.
LATENCY_BOUNDS: Final[tuple[float, ...]] = (
    1,
    2,
    3,
    5,
    7,
    10,
    15,
    20,
    25,
    30,
    40,
    50,
    60,
    75,
    100,
    125,
    150,
    200,
    250,
    300,
    400,
    500,
    750,
    1000,
    1500,
    2000,
    3000,
    5000,
    10000,
    600000,
)


def bucket_for(latency_ms: float) -> float:
    """Upper bound of the bucket holding `latency_ms`."""
    return LATENCY_BOUNDS[min(bisect_left(LATENCY_BOUNDS, latency_ms), len(LATENCY_BOUNDS) - 1)]


def percentile(histogram: Mapping[float, int], q: float) -> float | None:
    """Interpolated percentile (0 < q < 1) from {upper_bound: count}; None when empty.

    Accuracy is bounded by the bucket width at that latency (e.g. 50-60 ms around typical DNS times)."""
    total = sum(histogram.values())
    if total <= 0:
        return None
    target = q * total
    cumulative = 0
    for upper in sorted(histogram):
        count = histogram[upper]
        if count and cumulative + count >= target:
            lower = _lower_edge(upper)  # the bucket's real lower edge, not the previous non-empty bucket
            fraction = (target - cumulative) / count
            return round(lower + (upper - lower) * fraction, 2)
        cumulative += count
    return round(max(histogram), 2)  # pragma: no cover - unreachable when total > 0


def _lower_edge(upper: float) -> float:
    index = bisect_left(LATENCY_BOUNDS, upper)
    return float(LATENCY_BOUNDS[index - 1]) if index > 0 else 0.0
