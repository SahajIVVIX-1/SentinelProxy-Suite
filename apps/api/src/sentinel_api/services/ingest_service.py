"""Engine event ingestion: validate per item, de-duplicate by UUID, insert in one transaction,
update hourly rollups, run adaptive analysis, then publish live events.

Idempotency: an event whose UUID is already stored (or repeated in the batch) counts as `duplicate`
and is not stored again, so the engine can safely retry a batch.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.redact import redact_path
from sentinel_api.models.events import (
    CertEvent,
    DnsQuery,
    EngineLog,
    LatencyHourly,
    ProxyRequest,
    StatsHourly,
)
from sentinel_api.schemas.config import AdaptiveSettings, ProxyLogMode, ProxySettings
from sentinel_api.schemas.engine import (
    CertIssuedEvent,
    DnsQueryEvent,
    EngineEvent,
    EngineLogEvent,
    IngestResult,
    ProxyRequestEvent,
    RejectedEvent,
    event_adapter,
)
from sentinel_api.services.adaptive_analyzer import AdaptiveAnalyzer
from sentinel_api.services.config_service import get_settings
from sentinel_api.services.hub import Hub
from sentinel_api.services.latency import bucket_for

INSERT_CHUNK = 400  # rows per multi-VALUES INSERT (<= 17 columns -> well under SQLite's variable limit)
MAX_REPORTED_ERRORS = 100
LIVE_SAMPLE = 200  # live events published per batch per channel (the WS layer batches/samples again)

Model = type[DnsQuery] | type[ProxyRequest] | type[CertEvent] | type[EngineLog]


def hour_bucket(ts: datetime) -> datetime:
    return ts.replace(minute=0, second=0, microsecond=0)


def _dns_row(e: DnsQueryEvent, now: datetime) -> dict[str, Any]:
    return {
        "event_uuid": str(e.uuid),
        "ts": e.ts,
        "received_at": now,
        "client_ip": e.client_ip,
        "client_mac": e.client_mac,
        "qname": e.qname,
        "qtype": e.qtype,
        "action": e.action.value,
        "reason": e.reason,
        "rule": e.rule,
        "upstream": e.upstream,
        "rcode": e.rcode,
        "latency_ms": e.latency_ms,
        "profile": e.profile,
    }


def _proxy_row(e: ProxyRequestEvent, now: datetime, keep_path: bool) -> dict[str, Any]:
    return {
        "event_uuid": str(e.uuid),
        "ts": e.ts,
        "received_at": now,
        "client_ip": e.client_ip,
        "client_mac": e.client_mac,
        "method": e.method,
        "host": e.host,
        "port": e.port,
        "path": redact_path(e.path) if keep_path else None,
        "status": e.status,
        "bytes_in": e.bytes_in,
        "bytes_out": e.bytes_out,
        "intercepted": e.intercepted,
        "action": e.action.value,
        "reason": e.reason,
        "latency_ms": e.latency_ms,
    }


def _cert_row(e: CertIssuedEvent, now: datetime) -> dict[str, Any]:
    return {
        "event_uuid": str(e.uuid),
        "ts": e.ts,
        "received_at": now,
        "host": e.host,
        "serial": e.serial,
        "not_after": e.not_after,
    }


def _log_row(e: EngineLogEvent, now: datetime) -> dict[str, Any]:
    return {
        "event_uuid": str(e.uuid),
        "ts": e.ts,
        "received_at": now,
        "level": e.level,
        "component": e.component,
        "message": e.message,
    }


async def _existing_uuids(db: AsyncSession, model: Model, uuids: Sequence[str]) -> set[str]:
    found: set[str] = set()
    for i in range(0, len(uuids), INSERT_CHUNK):
        chunk = uuids[i : i + INSERT_CHUNK]
        found.update((await db.scalars(select(model.event_uuid).where(model.event_uuid.in_(chunk)))).all())
    return found


async def _insert(db: AsyncSession, model: Model, rows: list[dict[str, Any]]) -> None:
    for i in range(0, len(rows), INSERT_CHUNK):
        stmt = (
            sqlite_insert(model)
            .values(rows[i : i + INSERT_CHUNK])
            .on_conflict_do_nothing(index_elements=["event_uuid"])
        )
        await db.execute(stmt)


async def _bump_rollups(db: AsyncSession, kind: str, rows: list[dict[str, Any]]) -> None:
    agg: dict[tuple[datetime, str], list[float]] = defaultdict(lambda: [0, 0.0])
    for row in rows:
        acc = agg[(hour_bucket(row["ts"]), row["action"])]
        acc[0] += 1
        acc[1] += row["latency_ms"] or 0.0
    for (bucket, action), (count, latency) in agg.items():
        stmt = sqlite_insert(StatsHourly).values(
            bucket=bucket, kind=kind, action=action, count=int(count), sum_latency=latency
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["bucket", "kind", "action"],
            set_={
                "count": StatsHourly.count + stmt.excluded.count,
                "sum_latency": StatsHourly.sum_latency + stmt.excluded.sum_latency,
            },
        )
        await db.execute(stmt)


async def bump_latency_histogram(db: AsyncSession, rows: list[dict[str, Any]]) -> None:
    """Add DNS upstream latencies to the hourly histogram (one upsert per (hour, bucket))."""
    agg: dict[tuple[datetime, float], int] = defaultdict(int)
    for row in rows:
        if row.get("upstream") and row.get("latency_ms") is not None:
            agg[(hour_bucket(row["ts"]), bucket_for(float(row["latency_ms"])))] += 1
    for (bucket, le_ms), count in agg.items():
        stmt = sqlite_insert(LatencyHourly).values(bucket=bucket, le_ms=le_ms, count=count)
        stmt = stmt.on_conflict_do_update(
            index_elements=["bucket", "le_ms"], set_={"count": LatencyHourly.count + stmt.excluded.count}
        )
        await db.execute(stmt)


async def ingest(
    db: AsyncSession, raw_events: Sequence[Any], *, analyzer: AdaptiveAnalyzer, hub: Hub | None
) -> IngestResult:
    errors: list[RejectedEvent] = []
    valid: list[EngineEvent] = []
    for index, raw in enumerate(raw_events):
        try:
            valid.append(event_adapter.validate_python(raw))
        except ValidationError as exc:
            uuid_hint = str(raw.get("uuid"))[:36] if isinstance(raw, dict) and raw.get("uuid") else None
            errors.append(
                RejectedEvent(
                    index=index,
                    uuid=uuid_hint,
                    errors=[
                        {"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()
                    ],
                )
            )

    # De-duplicate within the batch (first occurrence wins).
    seen: set[str] = set()
    unique: list[EngineEvent] = []
    for event in valid:
        key = str(event.uuid)
        if key not in seen:
            seen.add(key)
            unique.append(event)
    duplicate = len(valid) - len(unique)

    by_type: dict[str, list[Any]] = defaultdict(list)
    for event in unique:
        by_type[event.type].append(event)

    now = clock.now()
    proxy_settings = await get_settings(db, "proxy", ProxySettings)
    keep_path = proxy_settings.log_mode is ProxyLogMode.FULL_URL

    plan: list[tuple[str, Model]] = [
        ("dns_query", DnsQuery),
        ("proxy_request", ProxyRequest),
        ("cert_issued", CertEvent),
        ("engine_log", EngineLog),
    ]
    inserted: dict[str, list[Any]] = {}
    for event_type, model in plan:
        events = by_type.get(event_type, [])
        if not events:
            continue
        existing = await _existing_uuids(db, model, [str(e.uuid) for e in events])
        fresh = [e for e in events if str(e.uuid) not in existing]
        duplicate += len(events) - len(fresh)
        inserted[event_type] = fresh
        if not fresh:
            continue
        if event_type == "dns_query":
            rows = [_dns_row(e, now) for e in fresh]
            await _insert(db, model, rows)
            await _bump_rollups(db, "dns", rows)
            await bump_latency_histogram(db, rows)
        elif event_type == "proxy_request":
            rows = [_proxy_row(e, now, keep_path) for e in fresh]
            await _insert(db, model, rows)
            await _bump_rollups(db, "proxy", rows)
        elif event_type == "cert_issued":
            await _insert(db, model, [_cert_row(e, now) for e in fresh])
        else:
            await _insert(db, model, [_log_row(e, now) for e in fresh])

    new_suggestions: list[str] = []
    dns_fresh: list[DnsQueryEvent] = inserted.get("dns_query", [])
    if dns_fresh:
        adaptive = await get_settings(db, "adaptive", AdaptiveSettings)
        new_suggestions = await analyzer.apply(db, dns_fresh, adaptive)

    await db.commit()

    if hub is not None:
        _publish(hub, inserted, new_suggestions, keep_path)
    accepted = sum(len(v) for v in inserted.values())
    return IngestResult(
        accepted=accepted, duplicate=duplicate, rejected=len(errors), errors=errors[:MAX_REPORTED_ERRORS]
    )


def _publish(hub: Hub, inserted: dict[str, list[Any]], new_suggestions: list[str], keep_path: bool) -> None:
    for event in inserted.get("dns_query", [])[-LIVE_SAMPLE:]:
        hub.publish(
            "live.dns",
            {
                "ts": event.ts.isoformat(),
                "client_ip": event.client_ip,
                "client_mac": event.client_mac,
                "qname": event.qname,
                "qtype": event.qtype,
                "action": event.action.value,
                "reason": event.reason,
                "rcode": event.rcode,
                "latency_ms": event.latency_ms,
            },
        )
    for event in inserted.get("proxy_request", [])[-LIVE_SAMPLE:]:
        hub.publish(
            "live.proxy",
            {
                "ts": event.ts.isoformat(),
                "client_ip": event.client_ip,
                "method": event.method,
                "host": event.host,
                "port": event.port,
                "path": redact_path(event.path) if keep_path else None,
                "status": event.status,
                "action": event.action.value,
                "intercepted": event.intercepted,
            },
        )
    if new_suggestions:
        hub.publish(
            "adaptive", {"new_suggestions": new_suggestions[:LIVE_SAMPLE], "count": len(new_suggestions)}
        )
