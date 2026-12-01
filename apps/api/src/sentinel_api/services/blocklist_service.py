"""Blocklist sources, entries, stats, and import/sync jobs.

An entry blocks its domain and every subdomain. Custom entries have source_id NULL.
Sync/import of a source replaces that source's entries: rows are upserted with the job id, then
rows not seen in this run are deleted, so the source is never empty mid-sync. Counts are exact.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import structlog
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.core.clock import clock
from sentinel_api.core.domains import ListFormat, parse_lines, try_normalize
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import AppliesTo, BlocklistEntry, BlocklistSource, Job, JobStatus
from sentinel_api.models.user import User
from sentinel_api.schemas.config import (
    BlocklistStats,
    EntriesAdd,
    EntriesAddResult,
    EntriesRemove,
    EntriesRemoveResult,
    SourceCreate,
    SourceUpdate,
)
from sentinel_api.services import fetch
from sentinel_api.services.config_service import bump_blocklist, diff, record_change, targets_for
from sentinel_api.services.context import RequestContext
from sentinel_api.services.jobs import JobRunner

log = structlog.get_logger("sentinel_api.blocklists")

CHUNK_SIZE = 2000  # rows per INSERT (6 bound params each; well under SQLite's variable limit)
INVALID_SAMPLE_LIMIT = 20
MAX_IMPORT_BYTES = 50 * 1024 * 1024


# ------------------------------------------------------------------ sources


async def list_sources(db: AsyncSession) -> list[BlocklistSource]:
    return list((await db.scalars(select(BlocklistSource).order_by(BlocklistSource.id))).all())


async def get_source(db: AsyncSession, source_id: int) -> BlocklistSource:
    source = await db.get(BlocklistSource, source_id)
    if source is None:
        raise AppError(404, "not_found", "Blocklist source not found")
    return source


async def _flush(db: AsyncSession, code: str, message: str) -> None:
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(409, code, message) from exc


_SOURCE_FIELDS = ("name", "url", "format", "applies_to", "enabled", "refresh_interval_hours")


def _source_state(source: BlocklistSource) -> dict[str, Any]:
    return {f: getattr(source, f) for f in _SOURCE_FIELDS}


async def create_source(
    db: AsyncSession, data: SourceCreate, *, actor: User, ctx: RequestContext
) -> BlocklistSource:
    values = data.model_dump(mode="json")
    now = clock.now()
    source = BlocklistSource(**values, created_at=now, updated_at=now, entry_count=0)
    db.add(source)
    await _flush(db, "source_exists", "A source with this name exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.blocklist.source.create",
        target_type="blocklist_source",
        target_id=source.id,
        details=values,
    )
    await db.commit()
    return source


async def update_source(
    db: AsyncSession, source_id: int, data: SourceUpdate, *, actor: User, ctx: RequestContext
) -> BlocklistSource:
    source = await get_source(db, source_id)
    before = _source_state(source)
    values = data.model_dump(mode="json", exclude_unset=True)
    for key, value in values.items():
        if value is None and key not in ("url", "refresh_interval_hours"):
            continue
        setattr(source, key, value)
    changes = diff(before, _source_state(source))
    if not changes:
        return source
    if "applies_to" in changes:  # entries inherit the source's target
        for entry in (
            await db.scalars(select(BlocklistEntry).where(BlocklistEntry.source_id == source_id))
        ).all():
            entry.applies_to = source.applies_to
    source.updated_at = clock.now()
    if "applies_to" in changes or "enabled" in changes:
        await bump_blocklist(db, targets_for(str(before["applies_to"])) | targets_for(str(source.applies_to)))
    await _flush(db, "source_exists", "A source with this name exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.blocklist.source.update",
        target_type="blocklist_source",
        target_id=source.id,
        details={"changes": {k: [str(a), str(b)] for k, (a, b) in changes.items()}},
    )
    await db.commit()
    return source


async def _active_job(db: AsyncSession, source_id: int) -> Job | None:
    return await db.scalar(
        select(Job).where(Job.source_id == source_id, Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING]))
    )


async def delete_source(db: AsyncSession, source_id: int, *, actor: User, ctx: RequestContext) -> None:
    source = await get_source(db, source_id)
    if await _active_job(db, source_id) is not None:
        raise AppError(409, "job_active", "A job is running for this source; wait for it to finish")
    details = {"name": source.name, "entries": source.entry_count}
    targets = targets_for(str(source.applies_to))
    await db.delete(source)  # entries cascade
    await bump_blocklist(db, targets)
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.blocklist.source.delete",
        target_type="blocklist_source",
        target_id=source_id,
        details=details,
    )
    await db.commit()


# ------------------------------------------------------------------ entries


async def list_entries(
    db: AsyncSession,
    *,
    limit: int,
    offset: int,
    applies_to: AppliesTo | None = None,
    source_id: int | None = None,
    custom: bool | None = None,
    q: str | None = None,
) -> tuple[list[BlocklistEntry], int]:
    conds: list[Any] = []
    if applies_to is not None:
        conds.append(BlocklistEntry.applies_to == applies_to)
    if source_id is not None:
        conds.append(BlocklistEntry.source_id == source_id)
    if custom is True:
        conds.append(BlocklistEntry.source_id.is_(None))
    elif custom is False:
        conds.append(BlocklistEntry.source_id.is_not(None))
    if q:
        conds.append(BlocklistEntry.domain.contains(q.strip().lower(), autoescape=True))
    total = await db.scalar(select(func.count(BlocklistEntry.id)).where(*conds)) or 0
    items = (
        await db.scalars(
            select(BlocklistEntry)
            .where(*conds)
            .order_by(BlocklistEntry.domain, BlocklistEntry.id)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    return list(items), int(total)


def _normalize_inputs(values: Iterable[str]) -> tuple[list[str], int, int, list[str]]:
    """-> (unique valid domains, duplicates within input, invalid count, invalid samples)"""
    unique: dict[str, None] = {}
    duplicates = invalid = 0
    samples: list[str] = []
    for raw in values:
        normalized = try_normalize(raw)
        if normalized is None:
            invalid += 1
            if len(samples) < INVALID_SAMPLE_LIMIT:
                samples.append(raw[:100])
        elif normalized in unique:
            duplicates += 1
        else:
            unique[normalized] = None
    return list(unique), duplicates, invalid, samples


async def add_custom_entries(
    db: AsyncSession,
    data: EntriesAdd,
    *,
    actor: User | None,
    ctx: RequestContext | None,
    audit: bool = True,
    commit: bool = True,
) -> EntriesAddResult:
    """Insert custom entries. audit=False/commit=False lets a caller fold this into its own change."""
    domains, dup_in_request, invalid, samples = _normalize_inputs(data.domains)
    added = 0
    now = clock.now()
    for i in range(0, len(domains), CHUNK_SIZE):
        chunk = domains[i : i + CHUNK_SIZE]
        stmt = sqlite_insert(BlocklistEntry).values(
            [
                {
                    "domain": d,
                    "applies_to": data.applies_to,
                    "source_id": None,
                    "comment": data.comment,
                    "created_by_user_id": actor.id if actor else None,
                    "created_at": now,
                    "last_job_id": None,
                }
                for d in chunk
            ]
        )
        stmt = stmt.on_conflict_do_nothing(
            index_elements=["domain", "applies_to"], index_where=BlocklistEntry.source_id.is_(None)
        )
        result = await db.execute(stmt)
        added += int(getattr(result, "rowcount", 0) or 0)
    already = len(domains) - added
    if added:
        await bump_blocklist(db, targets_for(data.applies_to.value))
    if added and audit:
        await record_change(
            db,
            actor=actor,
            ctx=ctx,
            action="config.blocklist.entries.add",
            target_type="blocklist_entries",
            details={"added": added, "applies_to": data.applies_to.value, "sample": domains[:10]},
        )
    if commit:
        await db.commit()
    return EntriesAddResult(
        added=added, duplicates=already + dup_in_request, invalid=invalid, invalid_samples=samples
    )


async def remove_custom_entries(
    db: AsyncSession, data: EntriesRemove, *, actor: User, ctx: RequestContext
) -> EntriesRemoveResult:
    removed = not_found = 0
    ids = list(dict.fromkeys(data.ids))
    domains, _dups, invalid, _ = _normalize_inputs(data.domains)
    custom = BlocklistEntry.source_id.is_(None)
    for i in range(0, len(ids), CHUNK_SIZE):
        id_chunk = ids[i : i + CHUNK_SIZE]
        result = await db.execute(delete(BlocklistEntry).where(custom, BlocklistEntry.id.in_(id_chunk)))
        n = int(getattr(result, "rowcount", 0) or 0)
        removed += n
        not_found += len(id_chunk) - n
    for i in range(0, len(domains), CHUNK_SIZE):
        chunk = domains[i : i + CHUNK_SIZE]
        conds: list[Any] = [custom, BlocklistEntry.domain.in_(chunk)]
        if data.applies_to is not None:
            conds.append(BlocklistEntry.applies_to == data.applies_to)
        matched = set((await db.scalars(select(BlocklistEntry.domain).where(*conds))).all())
        result = await db.execute(delete(BlocklistEntry).where(*conds))
        removed += int(getattr(result, "rowcount", 0) or 0)
        not_found += len(set(chunk) - matched)
    if removed:
        await bump_blocklist(db, {"dns", "proxy"})
        await record_change(
            db,
            actor=actor,
            ctx=ctx,
            action="config.blocklist.entries.remove",
            target_type="blocklist_entries",
            details={"removed": removed},
        )
    await db.commit()
    return EntriesRemoveResult(removed=removed, not_found=not_found, invalid=invalid)


async def stats(db: AsyncSession) -> BlocklistStats:
    total = await db.scalar(select(func.count(BlocklistEntry.id))) or 0
    custom = (
        await db.scalar(select(func.count(BlocklistEntry.id)).where(BlocklistEntry.source_id.is_(None))) or 0
    )
    by_target = {t.value: 0 for t in AppliesTo}
    for target, n in (
        await db.execute(select(BlocklistEntry.applies_to, func.count()).group_by(BlocklistEntry.applies_to))
    ).all():
        by_target[AppliesTo(target).value] = int(n)
    rows = (
        await db.execute(
            select(BlocklistSource.id, BlocklistSource.name, func.count(BlocklistEntry.id))
            .outerjoin(BlocklistEntry, BlocklistEntry.source_id == BlocklistSource.id)
            .group_by(BlocklistSource.id)
            .order_by(BlocklistSource.id)
        )
    ).all()
    return BlocklistStats(
        total=int(total),
        custom=int(custom),
        by_applies_to=by_target,
        by_source=[{"source_id": sid, "name": name, "count": int(n)} for sid, name, n in rows],
    )


# ------------------------------------------------------------------ jobs


@dataclass
class IngestCounts:
    lines_valid: int = 0
    invalid: int = 0
    duplicates_in_file: int = 0
    added: int = 0
    removed: int = 0
    total: int = 0
    invalid_samples: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, int]:
        return {
            "valid": self.lines_valid,
            "invalid": self.invalid,
            "duplicates_in_file": self.duplicates_in_file,
            "added": self.added,
            "removed": self.removed,
            "total": self.total,
        }


async def get_job(db: AsyncSession, job_id: str) -> Job:
    job = await db.get(Job, job_id)
    if job is None:
        raise AppError(404, "not_found", "Job not found")
    return job


async def list_jobs(
    db: AsyncSession, *, limit: int, offset: int, source_id: int | None = None
) -> tuple[list[Job], int]:
    conds = [Job.source_id == source_id] if source_id is not None else []
    total = await db.scalar(select(func.count(Job.id)).where(*conds)) or 0
    items = (
        await db.scalars(
            select(Job).where(*conds).order_by(Job.created_at.desc()).limit(limit).offset(offset)
        )
    ).all()
    return list(items), int(total)


Notify = Callable[[str, dict[str, Any]], None]


def _notify(
    notify: Notify | None,
    job_id: str,
    source_id: int,
    status: str,
    counts: dict[str, int] | None = None,
    error: str | None = None,
) -> None:
    """Publish a job status change on the 'jobs' channel (best effort, never raises)."""
    if notify is None:
        return
    with contextlib.suppress(Exception):
        notify(
            "jobs",
            {
                "job_id": job_id,
                "source_id": source_id,
                "status": status,
                "counts": counts or {},
                "error": error,
            },
        )


async def _create_job(db: AsyncSession, *, job_type: str, source: BlocklistSource, actor: User | None) -> Job:
    job = Job(
        type=job_type,
        status=JobStatus.QUEUED,
        source_id=source.id,
        created_by_user_id=actor.id if actor else None,  # None = started by the scheduler
        counts={},
        progress=0.0,
        created_at=clock.now(),
    )
    db.add(job)
    try:
        await db.flush()
    except IntegrityError as exc:  # partial unique index: one active job per source (AUDIT #46)
        await db.rollback()
        raise AppError(409, "job_active", "A job is already queued or running for this source") from exc
    return job


async def start_sync(
    db: AsyncSession,
    runner: JobRunner,
    sessionmaker: async_sessionmaker[AsyncSession],
    source_id: int,
    *,
    actor: User | None,
    ctx: RequestContext,
    work_dir: Path,
    fetcher: Any = None,
    notify: Notify | None = None,
) -> Job:
    source = await get_source(db, source_id)
    if not source.url:
        raise AppError(409, "no_url", "This source has no URL; import a file instead")
    job = await _create_job(db, job_type="blocklist.sync", source=source, actor=actor)
    await db.commit()
    runner.spawn(
        _run_job(
            sessionmaker,
            job.id,
            source.id,
            url=source.url,
            file_path=None,
            work_dir=work_dir,
            ctx=ctx,
            fetcher=fetcher,
            notify=notify,
        )
    )
    _notify(notify, job.id, source.id, "queued")
    return job


async def start_import(
    db: AsyncSession,
    runner: JobRunner,
    sessionmaker: async_sessionmaker[AsyncSession],
    source_id: int,
    upload_path: Path,
    *,
    actor: User,
    ctx: RequestContext,
    notify: Notify | None = None,
) -> Job:
    source = await get_source(db, source_id)
    try:
        job = await _create_job(db, job_type="blocklist.import", source=source, actor=actor)
    except AppError:
        await anyio.Path(upload_path).unlink(missing_ok=True)
        raise
    await db.commit()
    runner.spawn(
        _run_job(
            sessionmaker,
            job.id,
            source.id,
            url=None,
            file_path=upload_path,
            work_dir=upload_path.parent,
            ctx=ctx,
            fetcher=None,
            notify=notify,
        )
    )
    _notify(notify, job.id, source.id, "queued")
    return job


async def _run_job(
    sessionmaker: async_sessionmaker[AsyncSession],
    job_id: str,
    source_id: int,
    *,
    url: str | None,
    file_path: Path | None,
    work_dir: Path,
    ctx: RequestContext,
    fetcher: Any,
    notify: Notify | None = None,
) -> None:
    path = file_path or work_dir / f"{job_id}.download"
    try:
        async with sessionmaker() as db:
            job = await get_job(db, job_id)
            job.status, job.started_at = JobStatus.RUNNING, clock.now()
            await db.commit()
        _notify(notify, job_id, source_id, "running")
        if url is not None:
            await anyio.Path(work_dir).mkdir(parents=True, exist_ok=True)
            await (fetcher or fetch.download)(url, path)
        counts = await ingest_file(sessionmaker, job_id, source_id, path)
        async with sessionmaker() as db:
            job = await get_job(db, job_id)
            source = await get_source(db, source_id)
            actor = await db.get(User, job.created_by_user_id) if job.created_by_user_id else None
            job.status, job.finished_at, job.progress, job.counts = (
                JobStatus.SUCCEEDED,
                clock.now(),
                1.0,
                counts.as_dict(),
            )
            source.entry_count, source.last_synced_at, source.last_status, source.last_error = (
                counts.total,
                clock.now(),
                "ok",
                None,
            )
            if counts.added or counts.removed:
                await bump_blocklist(db, targets_for(str(source.applies_to)))
                await record_change(
                    db,
                    actor=actor,
                    ctx=ctx,
                    action=f"config.{job.type}",
                    target_type="blocklist_source",
                    target_id=source_id,
                    details={**counts.as_dict(), "job_id": job_id, "invalid_samples": counts.invalid_samples},
                )
            await db.commit()
        _notify(notify, job_id, source_id, "succeeded", counts.as_dict())
    except Exception as exc:  # job failures are recorded, never raised into the event loop
        message = (
            str(exc)
            if isinstance(exc, (fetch.FetchError, AppError, UnicodeError, OSError))
            else type(exc).__name__
        )
        log.warning("job_failed", job_id=job_id, error=message)
        async with sessionmaker() as db:
            failed_job = await db.get(Job, job_id)
            failed_source = await db.get(BlocklistSource, source_id)
            if failed_job is not None:
                failed_job.status, failed_job.finished_at = JobStatus.FAILED, clock.now()
                failed_job.error = message[:500]
            if failed_source is not None:
                failed_source.last_status, failed_source.last_error = "failed", message[:500]
            await db.commit()
        _notify(notify, job_id, source_id, "failed", error=message[:500])
    finally:
        with contextlib.suppress(OSError):
            await anyio.Path(path).unlink(missing_ok=True)


async def ingest_file(
    sessionmaker: async_sessionmaker[AsyncSession], job_id: str, source_id: int, path: Path
) -> IngestCounts:
    """Parse `path` in the source's format and replace the source's entries, chunk by chunk."""
    counts = IngestCounts()
    async with sessionmaker() as db:
        source = await get_source(db, source_id)
        fmt, applies_to = ListFormat(source.format), source.applies_to
        before = (
            await db.scalar(
                select(func.count(BlocklistEntry.id)).where(BlocklistEntry.source_id == source_id)
            )
            or 0
        )
    size = max((await anyio.Path(path).stat()).st_size, 1)
    seen: set[str] = set()
    chunk: list[str] = []

    async def flush(progress: float) -> None:
        if not chunk:
            return
        now = clock.now()
        async with sessionmaker() as db:  # one transaction per chunk
            stmt = sqlite_insert(BlocklistEntry).values(
                [
                    {
                        "domain": d,
                        "applies_to": applies_to,
                        "source_id": source_id,
                        "comment": "",
                        "created_by_user_id": None,
                        "created_at": now,
                        "last_job_id": job_id,
                    }
                    for d in chunk
                ]
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=["source_id", "domain"],
                index_where=BlocklistEntry.source_id.is_not(None),
                set_={"last_job_id": stmt.excluded.last_job_id, "applies_to": stmt.excluded.applies_to},
            )
            await db.execute(stmt)
            job = await get_job(db, job_id)
            job.progress = round(min(progress, 0.99), 3)
            job.counts = counts.as_dict()
            await db.commit()
        chunk.clear()

    consumed = {"bytes": 0}

    def decoded_lines(handle: Iterable[bytes]) -> Iterable[str]:
        # Binary + manual decode: text-mode tell() is unavailable while iterating a file.
        for raw_line in handle:
            consumed["bytes"] += len(raw_line)
            yield raw_line.decode("utf-8", errors="replace")

    # Sync line reading is intentional: parsing yields to the event loop at every chunk flush (DB I/O).
    with path.open("rb") as handle:
        for normalized, raw in parse_lines(decoded_lines(handle), fmt):
            if normalized is None:
                counts.invalid += 1
                if len(counts.invalid_samples) < INVALID_SAMPLE_LIMIT:
                    counts.invalid_samples.append(raw[:100])
                continue
            if normalized in seen:
                counts.duplicates_in_file += 1
                continue
            seen.add(normalized)
            counts.lines_valid += 1
            chunk.append(normalized)
            if len(chunk) >= CHUNK_SIZE:
                await flush(consumed["bytes"] / size)

        await flush(1.0)

    async with sessionmaker() as db:
        result = await db.execute(
            delete(BlocklistEntry).where(
                BlocklistEntry.source_id == source_id,
                or_(BlocklistEntry.last_job_id.is_(None), BlocklistEntry.last_job_id != job_id),
            )
        )
        counts.removed = int(getattr(result, "rowcount", 0) or 0)
        await db.commit()
        counts.total = (
            await db.scalar(
                select(func.count(BlocklistEntry.id)).where(and_(BlocklistEntry.source_id == source_id))
            )
            or 0
        )
    counts.added = counts.total - (int(before) - counts.removed)
    return counts
