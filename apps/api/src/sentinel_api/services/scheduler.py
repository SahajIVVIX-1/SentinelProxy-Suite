"""In-process asyncio scheduler (one API process; not for multi-worker deployments).

Periodic tasks (disable all with SCHEDULER_ENABLED=false; tests call the run_* methods directly):
- version watch (1 s):     config / blocklist version changes -> engine SSE + UI "config" channel
- engine offline (10 s):   online -> offline transition -> audit event + "engine.status"
- source refresh (5 min):  sources whose refresh_interval_hours elapsed (skipped if a job is active)
- retention (1 h):         delete events older than log_retention_days / above max_log_rows, in small batches
- rollup reconcile (1 h):  recompute stats_hourly for the last hours from raw events (idempotent)
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Final

import structlog
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.core.clock import clock
from sentinel_api.core.config import Settings
from sentinel_api.core.errors import AppError
from sentinel_api.models.audit_event import AuditEvent
from sentinel_api.models.config import BlocklistSource, Job, JobStatus
from sentinel_api.models.events import (
    CertEvent,
    DnsQuery,
    EngineLog,
    LatencyHourly,
    ProxyRequest,
    StatsHourly,
)
from sentinel_api.schemas.config import SystemSettings
from sentinel_api.services import blocklist_service, engine_service
from sentinel_api.services.config_service import get_settings, get_versions
from sentinel_api.services.context import RequestContext
from sentinel_api.services.hub import ENGINE_CHANNEL, Hub
from sentinel_api.services.ingest_service import hour_bucket
from sentinel_api.services.jobs import JobRunner
from sentinel_api.services.latency import bucket_for

log = structlog.get_logger("sentinel_api.scheduler")

RETENTION_BATCH: Final = 5000
ROLLUP_RETENTION: Final = timedelta(days=400)
RECONCILE_HOURS: Final = 3
EVENT_TABLES: Final = (DnsQuery, ProxyRequest, CertEvent, EngineLog)
SCHEDULER_CTX: Final = RequestContext(ip=None, user_agent="sentinel-api-scheduler")


@dataclass
class Versions:
    config: int = -1
    dns: int = -1
    proxy: int = -1


@dataclass
class Scheduler:
    settings: Settings
    sessionmaker: async_sessionmaker[AsyncSession]
    hub: Hub
    runner: JobRunner
    fetcher: Any = None
    versions: Versions = field(default_factory=Versions)
    _tasks: list[asyncio.Task[None]] = field(default_factory=list)

    # ------------------------------------------------------------ lifecycle

    def start(self) -> None:
        if not self.settings.scheduler_enabled or self._tasks:
            return
        self._tasks = [
            asyncio.create_task(self._every(1.0, self.check_versions, "version_watch")),
            asyncio.create_task(self._every(10.0, self.check_engine_offline, "engine_offline")),
            asyncio.create_task(self._every(300.0, self.refresh_sources, "source_refresh")),
            asyncio.create_task(self._every(3600.0, self.run_retention, "retention")),
            asyncio.create_task(self._every(3600.0, self.reconcile_rollups, "rollups")),
        ]
        log.info("scheduler_started", tasks=len(self._tasks))

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks = []

    async def _every(self, seconds: float, job: Callable[[], Awaitable[Any]], name: str) -> None:
        while True:
            try:
                await job()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # a failing task must never kill the scheduler
                log.error("scheduler_task_failed", task=name, error=type(exc).__name__, detail=str(exc)[:200])
            await asyncio.sleep(seconds)

    # ------------------------------------------------------------ tasks

    async def check_versions(self) -> list[str]:
        """Publish config_changed / blocklist_changed when versions move. Returns what was published."""
        first_run = self.versions.config < 0
        latest: AuditEvent | None = None
        async with self.sessionmaker() as db:
            config, dns, proxy = await get_versions(db)
            if not first_run and config != self.versions.config:
                # Who made the (most recent) change, for "Settings updated by <actor>" in the UI.
                latest = await db.scalar(
                    select(AuditEvent)
                    .where(AuditEvent.action.like("config.%"))
                    .order_by(AuditEvent.id.desc())
                    .limit(1)
                )
        published: list[str] = []
        if not first_run and config != self.versions.config:
            payload: dict[str, object] = {"version": config}
            self.hub.publish(ENGINE_CHANNEL, {"event": "config_changed", **payload})
            self.hub.publish(
                "config",
                {
                    "event": "config_changed",
                    **payload,
                    "actor": latest.actor_username if latest else None,
                    "action": latest.action if latest else None,
                    "target_type": latest.target_type if latest else None,
                },
            )
            published.append("config_changed")
        for target, current, previous in (
            ("dns", dns, self.versions.dns),
            ("proxy", proxy, self.versions.proxy),
        ):
            if not first_run and current != previous:
                payload = {"applies_to": target, "version": current}
                self.hub.publish(ENGINE_CHANNEL, {"event": "blocklist_changed", **payload})
                self.hub.publish("config", {"event": "blocklist_changed", **payload})
                published.append(f"blocklist_changed:{target}")
        self.versions = Versions(config=config, dns=dns, proxy=proxy)
        return published

    async def check_engine_offline(self) -> bool:
        async with self.sessionmaker() as db:
            return await engine_service.check_offline(db, self.settings, self.hub)

    async def refresh_sources(self) -> list[int]:
        """Start sync jobs for due sources. Returns the source ids that were started."""
        now = clock.now()
        started: list[int] = []
        async with self.sessionmaker() as db:
            sources = (
                await db.scalars(
                    select(BlocklistSource).where(
                        BlocklistSource.enabled.is_(True),
                        BlocklistSource.url.is_not(None),
                        BlocklistSource.refresh_interval_hours.is_not(None),
                    )
                )
            ).all()
            active = set(
                (
                    await db.scalars(
                        select(Job.source_id).where(Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING]))
                    )
                ).all()
            )
            due = [
                s
                for s in sources
                if s.id not in active
                and (
                    s.last_synced_at is None
                    or now - s.last_synced_at >= timedelta(hours=int(s.refresh_interval_hours or 0))
                )
            ]
        for source in due:
            async with self.sessionmaker() as db:
                try:
                    await blocklist_service.start_sync(
                        db,
                        self.runner,
                        self.sessionmaker,
                        source.id,
                        actor=None,
                        ctx=SCHEDULER_CTX,
                        work_dir=self.settings.data_dir / "tmp",
                        fetcher=self.fetcher,
                        notify=self.hub.publish,
                    )
                    started.append(source.id)
                except AppError as exc:  # e.g. a job became active meanwhile: skip, retry next round
                    log.info("source_refresh_skipped", source_id=source.id, reason=exc.code)
        return started

    async def run_retention(self) -> dict[str, int]:
        """Delete events older than the retention window or above max rows, in small batches."""
        deleted: dict[str, int] = {}
        async with self.sessionmaker() as db:
            system = await get_settings(db, "system", SystemSettings)
        cutoff = clock.now() - timedelta(days=system.log_retention_days)
        for model in EVENT_TABLES:
            total = 0
            while True:  # by age
                async with self.sessionmaker() as db:
                    ids = select(model.id).where(model.ts < cutoff).order_by(model.id).limit(RETENTION_BATCH)
                    result = await db.execute(delete(model).where(model.id.in_(ids)))
                    await db.commit()
                n = int(getattr(result, "rowcount", 0) or 0)
                total += n
                if n < RETENTION_BATCH:
                    break
            async with self.sessionmaker() as db:
                count = int(await db.scalar(select(func.count(model.id))) or 0)
            excess = count - system.max_log_rows
            while excess > 0:  # by row cap: oldest first
                async with self.sessionmaker() as db:
                    ids = select(model.id).order_by(model.id).limit(min(RETENTION_BATCH, excess))
                    result = await db.execute(delete(model).where(model.id.in_(ids)))
                    await db.commit()
                n = int(getattr(result, "rowcount", 0) or 0)
                total += n
                excess -= n
                if n == 0:
                    break
            deleted[str(model.__tablename__)] = total
        async with self.sessionmaker() as db:
            result = await db.execute(
                delete(StatsHourly).where(StatsHourly.bucket < clock.now() - ROLLUP_RETENTION)
            )
            latency = await db.execute(
                delete(LatencyHourly).where(LatencyHourly.bucket < clock.now() - ROLLUP_RETENTION)
            )
            await db.commit()
        deleted["stats_hourly"] = int(getattr(result, "rowcount", 0) or 0)
        deleted["latency_hourly"] = int(getattr(latency, "rowcount", 0) or 0)
        if any(deleted.values()):
            log.info("retention_done", **deleted)
        return deleted

    async def reconcile_rollups(self, hours: int = RECONCILE_HOURS) -> int:
        """Recompute stats_hourly for the last `hours` hours (plus the current one) from raw events."""
        current = hour_bucket(clock.now())
        buckets = [current - timedelta(hours=h) for h in range(hours, -1, -1)]
        written = 0
        async with self.sessionmaker() as db:
            for kind, model in (("dns", DnsQuery), ("proxy", ProxyRequest)):
                for bucket in buckets:
                    end = bucket + timedelta(hours=1)
                    rows = (
                        await db.execute(
                            select(model.action, func.count(), func.coalesce(func.sum(model.latency_ms), 0.0))
                            .where(model.ts >= bucket, model.ts < end)
                            .group_by(model.action)
                        )
                    ).all()
                    await db.execute(
                        delete(StatsHourly).where(StatsHourly.bucket == bucket, StatsHourly.kind == kind)
                    )
                    for action, count, latency in rows:
                        db.add(
                            StatsHourly(
                                bucket=bucket,
                                kind=kind,
                                action=action,
                                count=int(count),
                                sum_latency=float(latency or 0.0),
                            )
                        )
                        written += 1
            for bucket in buckets:  # latency histogram for the same hours
                end = bucket + timedelta(hours=1)
                histogram: dict[float, int] = {}
                latencies = (
                    await db.scalars(
                        select(DnsQuery.latency_ms).where(
                            DnsQuery.ts >= bucket,
                            DnsQuery.ts < end,
                            DnsQuery.upstream.is_not(None),
                            DnsQuery.latency_ms.is_not(None),
                        )
                    )
                ).all()
                for value in latencies:
                    le = bucket_for(float(value or 0.0))
                    histogram[le] = histogram.get(le, 0) + 1
                await db.execute(delete(LatencyHourly).where(LatencyHourly.bucket == bucket))
                for le, count in histogram.items():
                    db.add(LatencyHourly(bucket=bucket, le_ms=le, count=count))
            await db.commit()
        return written
