"""Ingest + query benchmark against a temporary database (never touches DATA_DIR).

    uv run python -m sentinel_api.devtools.perf --events 200000 --batch 2000

Builds a fresh DB with the real migrations, seeds a blocklist, POSTs simulated engine events through
/api/v1/engine/events (in-process ASGI, same code path as the real API minus TCP), then measures
GET /api/v1/stats/overview?range=24h and GET /api/v1/logs/dns with filters as a logged-in admin.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import statistics
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx

from sentinel_api.core.config import Settings
from sentinel_api.db import migrate
from sentinel_api.devtools.fake_engine import TRACKERS, World, generate_events
from sentinel_api.main import create_app
from sentinel_api.models.user import Role
from sentinel_api.services import user_service
from sentinel_api.services.context import RequestContext

TOKEN = "perf-engine-token-" + "p" * 32
PASSWORD = "perf-admin-password-1"  # noqa: S105 - throwaway temp-DB account


def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(int(len(ordered) * q), len(ordered) - 1)]


async def _timed(client: httpx.AsyncClient, url: str, params: dict[str, Any], runs: int) -> dict[str, float]:
    samples: list[float] = []
    for _ in range(runs):
        started = time.perf_counter()
        res = await client.get(url, params=params)
        samples.append((time.perf_counter() - started) * 1000)
        res.raise_for_status()
    return {
        "p50_ms": round(statistics.median(samples), 1),
        "p95_ms": round(_pct(samples, 0.95), 1),
        "max_ms": round(max(samples), 1),
    }


async def run(events: int, batch: int, runs: int, seed: int, keep: Path | None) -> dict[str, Any]:
    workdir = keep or Path(tempfile.mkdtemp(prefix="sentinel-perf-"))
    db_path = workdir / "perf.db"
    url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    await asyncio.to_thread(migrate.upgrade, url)  # blocking; must not run on the event loop
    settings = Settings(
        session_secret="s" * 48,
        engine_api_token=TOKEN,
        database_url=url,
        data_dir=workdir,
        scheduler_enabled=False,
        log_level="WARNING",
        _env_file=None,
    )
    app = create_app(settings)
    rng = random.Random(seed)  # noqa: S311 - benchmark data

    # A realistic blocklist so ~5-15 % of queries are blocked
    world = World(
        blocklist_dns={*TRACKERS[:3], *(f"blocked{i}.example" for i in range(500))},
        blocklist_proxy={*TRACKERS[:3]},
    )
    async with app.state.sessionmaker() as db:
        await user_service.create_user(
            db, actor=None, username="perf", password=PASSWORD, role=Role.ADMIN, ctx=RequestContext()
        )
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
    engine = httpx.AsyncClient(
        transport=transport, base_url="http://perf", headers={"Authorization": f"Bearer {TOKEN}"}
    )
    ui = httpx.AsyncClient(transport=transport, base_url="http://perf")

    # Spread events over the last 24 h so the 24 h overview scans them all
    ingest_ms: list[float] = []
    started = time.perf_counter()
    sent = 0
    totals = {"accepted": 0, "duplicate": 0, "rejected": 0}
    while sent < events:
        n = min(batch, events - sent)
        payload = generate_events(rng, n, world, spread=timedelta(hours=23, minutes=55))
        t0 = time.perf_counter()
        res = await engine.post(
            "/api/v1/engine/events",
            content=json.dumps({"events": payload}),
            headers={"Content-Type": "application/json"},
        )
        ingest_ms.append((time.perf_counter() - t0) * 1000)
        res.raise_for_status()
        for k in totals:
            totals[k] += res.json()[k]
        sent += n
    ingest_seconds = time.perf_counter() - started

    login = await ui.post("/api/v1/auth/login", json={"username": "perf", "password": PASSWORD})
    login.raise_for_status()
    overview = await _timed(ui, "/api/v1/stats/overview", {"range": "24h"}, runs)
    logs_filtered = await _timed(
        ui,
        "/api/v1/logs/dns",
        {"action": "blocked", "client_ip": "192.168.1.21", "domain": "example", "limit": 100},
        runs,
    )
    logs_first_page = await _timed(ui, "/api/v1/logs/dns", {"limit": 100}, runs)
    await engine.aclose()
    await ui.aclose()
    await app.state.engine.dispose()

    size = sum(p.stat().st_size for p in workdir.glob("perf.db*"))
    return {
        "events_sent": sent,
        **totals,
        "ingest_seconds": round(ingest_seconds, 2),
        "events_per_second": round(sent / ingest_seconds),
        "batch_ms_p50": round(statistics.median(ingest_ms), 1),
        "batch_ms_p95": round(_pct(ingest_ms, 0.95), 1),
        "db_size_mb": round(size / 1024 / 1024, 1),
        "stats_overview_24h": overview,
        "logs_dns_filtered": logs_filtered,
        "logs_dns_first_page": logs_first_page,
        "workdir": str(workdir),
    }


def main() -> None:  # pragma: no cover - benchmark entry point
    parser = argparse.ArgumentParser(description="SentinelProxy API ingest/query benchmark")
    parser.add_argument("--events", type=int, default=200_000)
    parser.add_argument("--batch", type=int, default=2000)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--keep", type=Path, default=None, help="directory to keep the DB in")
    args = parser.parse_args()
    print(json.dumps(asyncio.run(run(args.events, args.batch, args.runs, args.seed, args.keep)), indent=2))


if __name__ == "__main__":  # pragma: no cover
    main()
