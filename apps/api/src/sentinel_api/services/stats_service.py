"""Traffic statistics.

Performance design (Step 4c benchmark: 200k events, p95 target 300 ms):
- 1h range, or any per-client view: series and latency percentiles from raw events (small row sets).
- 24h / 7d / 30d: series from stats_hourly and latency p50/p95 interpolated from latency_hourly, both
  maintained on ingest (computing them from raw rows cost ~1.9 s at 200k events).
- Top lists and block reasons always use raw events through covering indexes.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import Integer, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import DeviceAssignment
from sentinel_api.models.events import DnsQuery, LatencyHourly, ProxyRequest, StatsHourly
from sentinel_api.schemas.engine import ClientList, ClientStat, CountItem, SeriesPoint, StatsOverview
from sentinel_api.services.latency import percentile

# range -> (duration, bucket size in seconds)
RANGES: Final[dict[str, tuple[timedelta, int]]] = {
    "1h": (timedelta(hours=1), 300),
    "24h": (timedelta(hours=24), 3600),
    "7d": (timedelta(days=7), 6 * 3600),
    "30d": (timedelta(days=30), 86400),
}
RAW_SERIES_MAX: Final = timedelta(hours=1)  # longer ranges use the hourly rollups
TOP_N: Final = 10


def _epoch(column: Any) -> Any:
    return cast(func.strftime("%s", column), Integer)


def _bucket_start(ts: datetime, bucket_seconds: int) -> datetime:
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - epoch % bucket_seconds, tz=UTC)


async def _raw_series(
    db: AsyncSession,
    model: type[DnsQuery] | type[ProxyRequest],
    start: datetime,
    bucket: int,
    client_ip: str | None,
) -> dict[int, dict[str, int]]:
    epoch = _epoch(model.ts)
    bucket_expr = epoch - (epoch % bucket)  # integer bucket start (SQLAlchemy 2 '/' is true division)
    stmt = (
        select(bucket_expr.label("b"), model.action, func.count())
        .where(model.ts >= start)
        .group_by("b", model.action)
    )
    if client_ip:
        stmt = stmt.where(model.client_ip == client_ip)
    out: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for b, action, n in (await db.execute(stmt)).all():
        out[int(b)][action] += int(n)
    return out


async def _rollup_series(
    db: AsyncSession, kind: str, start: datetime, bucket: int
) -> dict[int, dict[str, int]]:
    stmt = select(StatsHourly.bucket, StatsHourly.action, StatsHourly.count).where(
        StatsHourly.kind == kind, StatsHourly.bucket >= start - timedelta(hours=1)
    )
    out: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for hour, action, n in (await db.execute(stmt)).all():
        epoch = int(hour.timestamp())
        out[epoch - epoch % bucket][action] += int(n)
    return out


async def _top(
    db: AsyncSession,
    column: Any,
    model: type[DnsQuery] | type[ProxyRequest],
    start: datetime,
    *,
    blocked_only: bool = False,
    client_ip: str | None = None,
) -> list[CountItem]:
    stmt = select(column, func.count().label("n")).where(model.ts >= start)
    if blocked_only:
        stmt = stmt.where(model.action == "blocked")
    if client_ip:
        stmt = stmt.where(model.client_ip == client_ip)
    stmt = stmt.group_by(column).order_by(func.count().desc(), column).limit(TOP_N)
    return [
        CountItem(key=str(key) if key is not None else "unknown", count=int(n))
        for key, n in (await db.execute(stmt)).all()
    ]


async def _percentiles(db: AsyncSession, start: datetime, client_ip: str | None) -> dict[str, float | None]:
    base = select(DnsQuery.latency_ms).where(
        DnsQuery.ts >= start, DnsQuery.upstream.is_not(None), DnsQuery.latency_ms.is_not(None)
    )
    if client_ip:
        base = base.where(DnsQuery.client_ip == client_ip)
    total = await db.scalar(select(func.count()).select_from(base.subquery())) or 0
    result: dict[str, float | None] = {"p50": None, "p95": None, "samples": float(total)}
    if not total:
        return result
    for label, q in (("p50", 0.50), ("p95", 0.95)):
        offset = min(int(total * q), total - 1)
        value = await db.scalar(base.order_by(DnsQuery.latency_ms).limit(1).offset(offset))
        result[label] = round(float(value), 2) if value is not None else None
    return result


async def _histogram_percentiles(db: AsyncSession, start: datetime) -> dict[str, float | None]:
    rows = (
        await db.execute(
            select(LatencyHourly.le_ms, func.sum(LatencyHourly.count))
            .where(LatencyHourly.bucket >= start - timedelta(hours=1))
            .group_by(LatencyHourly.le_ms)
        )
    ).all()
    histogram = {float(le): int(n) for le, n in rows}
    return {
        "p50": percentile(histogram, 0.50),
        "p95": percentile(histogram, 0.95),
        "samples": float(sum(histogram.values())),
    }


def _range(range_: str) -> tuple[timedelta, int]:
    if range_ not in RANGES:
        raise AppError(422, "validation_error", f"range must be one of {', '.join(RANGES)}")
    return RANGES[range_]


async def clients(db: AsyncSession, range_: str, *, limit: int = 500) -> ClientList:
    """Per-client DNS activity in the range, busiest first, with the device assignment label."""
    duration, _ = _range(range_)
    start = clock.now() - duration
    blocked = func.sum(cast(DnsQuery.action == "blocked", Integer))
    rows = (
        await db.execute(
            select(DnsQuery.client_ip, func.count(), blocked, func.max(DnsQuery.ts))
            .where(DnsQuery.ts >= start)
            .group_by(DnsQuery.client_ip)
            .order_by(func.count().desc(), DnsQuery.client_ip)
            .limit(limit)
        )
    ).all()
    total = (
        await db.scalar(select(func.count(func.distinct(DnsQuery.client_ip))).where(DnsQuery.ts >= start))
        or 0
    )
    ips = [r[0] for r in rows]
    macs: dict[str, str] = {}
    if ips:
        latest = (
            select(DnsQuery.client_ip, DnsQuery.client_mac, func.max(DnsQuery.ts))
            .where(DnsQuery.ts >= start, DnsQuery.client_ip.in_(ips), DnsQuery.client_mac.is_not(None))
            .group_by(DnsQuery.client_ip)
        )
        macs = {ip: mac for ip, mac, _ in (await db.execute(latest)).all() if mac}
    assignments = (await db.scalars(select(DeviceAssignment))).all()
    by_ip = {a.ip: a for a in assignments if a.ip}
    by_mac = {a.mac: a for a in assignments if a.mac}
    items = []
    for ip, n, b, last in rows:
        mac = macs.get(ip)
        assignment = by_ip.get(ip) or (by_mac.get(mac) if mac else None)
        items.append(
            ClientStat(
                client_ip=ip,
                client_mac=mac,
                label=assignment.label if assignment else None,
                profile_id=assignment.profile_id if assignment else None,
                queries=int(n),
                blocked=int(b or 0),
                blocked_pct=round(100.0 * int(b or 0) / int(n), 2) if n else 0.0,
                last_seen=last,
            )
        )
    return ClientList(range=range_, items=items, total=int(total), limit=limit)


async def overview(db: AsyncSession, range_: str, *, client_ip: str | None = None) -> StatsOverview:
    duration, bucket = _range(range_)
    now = clock.now()
    start = now - duration

    if duration <= RAW_SERIES_MAX or client_ip:
        dns_series = await _raw_series(db, DnsQuery, start, bucket, client_ip)
        proxy_series = await _raw_series(db, ProxyRequest, start, bucket, client_ip)
    else:
        dns_series = await _rollup_series(db, "dns", start, bucket)
        proxy_series = await _rollup_series(db, "proxy", start, bucket)

    first = int(_bucket_start(start, bucket).timestamp())
    last = int(_bucket_start(now, bucket).timestamp())
    series: list[SeriesPoint] = []
    totals = {"dns": 0, "dns_blocked": 0, "dns_rewritten": 0, "proxy": 0, "proxy_blocked": 0}
    for b in range(first, last + 1, bucket):
        d, p = dns_series.get(b, {}), proxy_series.get(b, {})
        point = SeriesPoint(
            bucket=datetime.fromtimestamp(b, tz=UTC),
            dns_total=sum(d.values()),
            dns_blocked=d.get("blocked", 0),
            dns_rewritten=d.get("rewritten", 0),
            proxy_total=sum(p.values()),
            proxy_blocked=p.get("blocked", 0),
        )
        series.append(point)
        totals["dns"] += point.dns_total
        totals["dns_blocked"] += point.dns_blocked
        totals["dns_rewritten"] += point.dns_rewritten
        totals["proxy"] += point.proxy_total
        totals["proxy_blocked"] += point.proxy_blocked

    reasons: dict[str, int] = defaultdict(int)
    for model in (DnsQuery, ProxyRequest):
        stmt = select(model.reason, func.count()).where(model.ts >= start, model.action == "blocked")
        if client_ip:
            stmt = stmt.where(model.client_ip == client_ip)
        for reason, n in (await db.execute(stmt.group_by(model.reason))).all():
            reasons[reason or "unknown"] += int(n)

    def pct(part: int, whole: int) -> float:
        return round(100.0 * part / whole, 2) if whole else 0.0

    return StatsOverview(
        range=range_,
        **{"from": start},
        to=now,
        bucket_seconds=bucket,
        dns_total=totals["dns"],
        dns_blocked=totals["dns_blocked"],
        dns_blocked_pct=pct(totals["dns_blocked"], totals["dns"]),
        proxy_total=totals["proxy"],
        proxy_blocked=totals["proxy_blocked"],
        proxy_blocked_pct=pct(totals["proxy_blocked"], totals["proxy"]),
        dns_rewritten=totals["dns_rewritten"],
        active_clients=(
            (1 if totals["dns"] else 0)
            if client_ip
            else int(
                await db.scalar(
                    select(func.count(func.distinct(DnsQuery.client_ip))).where(DnsQuery.ts >= start)
                )
                or 0
            )
        ),
        series=series,
        top_domains=await _top(db, DnsQuery.qname, DnsQuery, start, client_ip=client_ip),
        top_blocked_domains=await _top(
            db, DnsQuery.qname, DnsQuery, start, blocked_only=True, client_ip=client_ip
        ),
        top_clients=[] if client_ip else await _top(db, DnsQuery.client_ip, DnsQuery, start),
        block_reasons=[
            CountItem(key=k, count=v) for k, v in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        upstream_latency_ms=(
            await _percentiles(db, start, client_ip)
            if duration <= RAW_SERIES_MAX or client_ip
            else await _histogram_percentiles(db, start)
        ),
    )
