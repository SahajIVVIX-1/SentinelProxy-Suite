"""In-process background job runner (blocklist imports/syncs). State lives in the `jobs` table."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

import structlog
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.core.clock import clock
from sentinel_api.models.config import Job, JobStatus

log = structlog.get_logger("sentinel_api.jobs")


class JobRunner:
    def __init__(self) -> None:
        self._tasks: set[asyncio.Task[None]] = set()

    def spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    @property
    def active(self) -> int:
        return len(self._tasks)

    async def wait_idle(self) -> None:
        """Wait for every running job (used by tests and graceful shutdown)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def shutdown(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*list(self._tasks), return_exceptions=True)


async def mark_interrupted(sessionmaker: async_sessionmaker[AsyncSession]) -> int:
    """On startup: jobs left queued/running by a previous process can never finish."""
    async with sessionmaker() as db:
        result = await db.execute(
            update(Job)
            .where(Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING]))
            .values(status=JobStatus.FAILED, error="interrupted: the API restarted", finished_at=clock.now())
        )
        await db.commit()
        count = int(getattr(result, "rowcount", 0) or 0)
    if count:
        log.warning("jobs_marked_interrupted", count=count)
    return count
