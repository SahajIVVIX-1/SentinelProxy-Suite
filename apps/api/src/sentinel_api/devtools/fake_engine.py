"""Fake engine: a development/demo data source that speaks the real engine contract.

    uv run sentinel-api fake-engine --rate 20 --duration 60 --seed 7
    uv run python -m tools.fake_engine --rate 20      (from apps/api)

It authenticates with ENGINE_API_TOKEN, pulls GET /engine/config and the DNS/proxy blocklist exports,
listens to GET /engine/stream (re-pulling on config_changed / blocklist_changed), sends a heartbeat
every 10 s and gzip'd event batches every second: several devices, real-looking domains, ~5-15 %
blocked using the actual blocklist, trackers, NXDOMAIN bursts (which trigger adaptive suggestions),
proxy requests, occasional cert_issued and engine_log events. It never touches the host.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import random
import secrets
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx

from sentinel_api.core.domains import candidate_parents
from sentinel_api.core.ports import ports

if TYPE_CHECKING:
    from sentinel_api.core.config import Settings

ENGINE_VERSION = "fake-1.0"


@dataclass(frozen=True)
class Device:
    label: str
    ip: str
    mac: str
    profile: str | None


DEVICES: tuple[Device, ...] = (
    Device("Aarav's phone", "192.168.1.21", "02:1a:2b:3c:4d:21", "kids"),
    Device("Living-room TV", "192.168.1.30", "02:1a:2b:3c:4d:30", "guest"),
    Device("Work laptop", "192.168.1.42", "02:1a:2b:3c:4d:42", "work"),
    Device("Kids tablet", "192.168.1.55", "02:1a:2b:3c:4d:55", "kids"),
    Device("Guest phone", "192.168.1.77", "02:1a:2b:3c:4d:77", "guest"),
    Device("Desktop PC", "192.168.1.10", "02:1a:2b:3c:4d:10", None),
)
POPULAR = (
    "www.google.com",
    "www.youtube.com",
    "i.ytimg.com",
    "api.github.com",
    "github.com",
    "cdn.jsdelivr.net",
    "fonts.gstatic.com",
    "www.wikipedia.org",
    "en.wikipedia.org",
    "www.amazon.in",
    "m.media-amazon.com",
    "www.netflix.com",
    "occ-0-2087-2186.1.nflxso.net",
    "web.whatsapp.com",
    "graph.instagram.com",
    "www.reddit.com",
    "outlook.office365.com",
    "login.microsoftonline.com",
    "update.googleapis.com",
    "time.windows.com",
    "api.spotify.com",
    "www.hotstar.com",
    "www.flipkart.com",
    "pypi.org",
    "registry.npmjs.org",
    "news.ycombinator.com",
    "www.bbc.co.uk",
    "zoom.us",
    "slack.com",
    "cloudflare.com",
)
TRACKERS = (
    "ads.adnetwork-example.com",
    "pixel.facebook.com",
    "track.adform.net",
    "analytics.tiktok.com",
    "telemetry.microsoft.com",
    "my-ads.cdn-example.net",
    "app-analytics.services.example.com",
)
SUSPICIOUS = ("cheap-deals.xyz", "login-verify.top", "free-gift.click", "update-now.zip", "promo.quest")
NX_BASES = ("badcdn.net", "c2-relay.example")
QTYPES = ("A", "A", "A", "AAAA", "AAAA", "HTTPS")
COMPONENTS = ("dns", "proxy", "certs", "system")


@dataclass
class World:
    """What the fake engine currently 'knows' (refreshed from the API)."""

    blocklist_dns: set[str] = field(default_factory=set)
    blocklist_proxy: set[str] = field(default_factory=set)
    config_version: int = 0
    blocklist_versions: dict[str, int] = field(default_factory=lambda: {"dns": 0, "proxy": 0})
    upstream: str = "1.1.1.1:53"
    no_intercept: set[str] = field(default_factory=set)
    seen_hosts: set[str] = field(default_factory=set)


def _blocked_by(domain: str, blocklist: set[str]) -> str | None:
    for parent in candidate_parents(domain):
        if parent in blocklist:
            return parent
    return None


def generate_events(
    rng: random.Random,
    count: int,
    world: World,
    *,
    now: Callable[[], datetime] | None = None,
    spread: timedelta | None = None,
) -> list[dict[str, Any]]:
    """Return `count` realistic events (mostly DNS, ~25 % proxy, a few certs/logs)."""
    clock_now = now or (lambda: datetime.now(UTC))
    events: list[dict[str, Any]] = []
    block_pool = sorted(world.blocklist_dns)
    for _ in range(count):
        base_ts = clock_now()
        ts = base_ts - timedelta(seconds=rng.uniform(0, spread.total_seconds())) if spread else base_ts
        device = rng.choice(DEVICES)
        roll = rng.random()
        if roll < 0.62:
            events.append(_dns_event(rng, ts, device, world, block_pool))
        elif roll < 0.92:
            events.append(_proxy_event(rng, ts, device, world))
        elif roll < 0.97:
            host = rng.choice(POPULAR)
            events.append(
                {
                    "type": "cert_issued",
                    "uuid": str(uuid.uuid4()),
                    "ts": ts.isoformat(),
                    "host": host,
                    "serial": secrets.token_hex(16),
                    "not_after": (ts + timedelta(days=397)).isoformat(),
                }
            )
        else:
            events.append(
                {
                    "type": "engine_log",
                    "uuid": str(uuid.uuid4()),
                    "ts": ts.isoformat(),
                    "level": rng.choice(("warn", "warn", "error")),
                    "component": rng.choice(COMPONENTS),
                    "message": rng.choice(
                        (
                            "upstream 1.1.1.1:53 timed out, retrying next upstream",
                            "TLS handshake failed with client (certificate not trusted?)",
                            "slow blocklist reload (1.8 s)",
                            "CONNECT to private address refused",
                        )
                    ),
                }
            )
    return events


def _dns_event(
    rng: random.Random, ts: datetime, device: Device, world: World, block_pool: Sequence[str]
) -> dict[str, Any]:
    roll = rng.random()
    rcode = "NOERROR"
    if block_pool and roll < 0.07:
        qname = rng.choice(block_pool)
        if rng.random() < 0.5:
            qname = f"{rng.choice(('www', 'cdn', 'static', 'img'))}.{qname}"
    elif roll < 0.16:
        qname = rng.choice(TRACKERS)
    elif roll < 0.19:
        qname = rng.choice(SUSPICIOUS)
    elif roll < 0.23:
        qname = (
            f"{secrets.token_hex(3)}.{rng.choice(NX_BASES)}"
            if rng.random() < 0.3
            else f"x{rng.randint(1, 3)}.{rng.choice(NX_BASES)}"
        )
        rcode = "NXDOMAIN"
    else:
        qname = rng.choice(POPULAR)
    matched = _blocked_by(qname, world.blocklist_dns)
    action, reason, rule = "allowed", None, None
    if matched:
        action, reason, rule = "blocked", "blocklist", matched
    elif device.profile == "kids" and (qname in TRACKERS or qname in SUSPICIOUS):
        action, reason, rule = "blocked", "policy", f"profile:{device.profile}"
    upstream = None if action == "blocked" else world.upstream
    latency = None if action == "blocked" else round(rng.lognormvariate(3.2, 0.5), 2)
    return {
        "type": "dns_query",
        "uuid": str(uuid.uuid4()),
        "ts": ts.isoformat(),
        "client_ip": device.ip,
        "client_mac": device.mac,
        "qname": qname,
        "qtype": rng.choice(QTYPES),
        "action": action,
        "reason": reason,
        "rule": rule,
        "upstream": upstream,
        "rcode": rcode if action != "blocked" else None,
        "latency_ms": latency,
        "profile": device.profile,
    }


def _proxy_event(rng: random.Random, ts: datetime, device: Device, world: World) -> dict[str, Any]:
    host = rng.choice(POPULAR) if rng.random() < 0.9 else rng.choice(TRACKERS)
    matched = _blocked_by(host, world.blocklist_proxy)
    https = rng.random() < 0.85
    intercepted = https and host not in world.no_intercept
    action = "blocked" if matched else ("error" if rng.random() < 0.02 else "allowed")
    return {
        "type": "proxy_request",
        "uuid": str(uuid.uuid4()),
        "ts": ts.isoformat(),
        "client_ip": device.ip,
        "client_mac": device.mac,
        "method": "CONNECT" if https and not intercepted else rng.choice(("GET", "GET", "POST")),
        "host": host,
        "port": 443 if https else 80,
        "path": rng.choice(("/", "/api/v1/items", "/search?q=weather", "/static/app.js")),
        "status": None if action != "allowed" else rng.choice((200, 200, 200, 204, 301, 304, 404)),
        "bytes_in": rng.randint(200, 4000),
        "bytes_out": rng.randint(500, 250_000) if action == "allowed" else 0,
        "intercepted": intercepted,
        "action": action,
        "reason": "blocklist" if matched else None,
        "latency_ms": round(rng.lognormvariate(4.0, 0.6), 2),
    }


# ------------------------------------------------------------------ runtime


class FakeEngine:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        rate: float,
        duration: float | None,
        seed: int | None,
        transport: httpx.AsyncBaseTransport | None = None,
        out: Callable[[str], None] = print,
        backfill_hours: float = 0,
    ) -> None:
        self.rng = random.Random(seed)  # noqa: S311 - simulation data, not security
        self.rate = rate
        self.duration = duration
        self.backfill_hours = backfill_hours
        self.world = World()
        self.out = out
        self.started = time.monotonic()
        self.sent = {"accepted": 0, "duplicate": 0, "rejected": 0}
        self.client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            transport=transport,
            timeout=30.0,
            headers={"Authorization": f"Bearer {token}"},
        )

    async def close(self) -> None:
        await self.client.aclose()

    async def pull_config(self) -> None:
        res = await self.client.get("/api/v1/engine/config")
        res.raise_for_status()
        snap = res.json()
        self.world.config_version = int(snap["version"])
        selected = [u for u in snap["dns"]["upstreams"] if u["enabled"] and u["selected"]]
        if selected:
            self.world.upstream = f"{selected[0]['address']}:{selected[0]['port']}"
        self.world.no_intercept = set(snap["proxy"]["no_intercept_hosts"])
        self.out(f"[config] version {self.world.config_version}, upstream {self.world.upstream}")

    async def pull_blocklist(self, target: str) -> None:
        res = await self.client.get("/api/v1/engine/blocklist/export", params={"applies_to": target})
        res.raise_for_status()
        domains = {line for line in res.text.splitlines() if line}
        setattr(self.world, f"blocklist_{target}", domains)
        self.world.blocklist_versions[target] = int(res.headers.get("x-blocklist-version", "0"))
        self.out(
            f"[blocklist] {target}: {len(domains)} domains (version {self.world.blocklist_versions[target]})"
        )

    async def heartbeat(self) -> None:
        uptime = int(time.monotonic() - self.started)
        res = await self.client.post(
            "/api/v1/engine/heartbeat",
            json={
                "engine_version": ENGINE_VERSION,
                "applied_config_version": self.world.config_version,
                "applied_blocklist_versions": self.world.blocklist_versions,
                "uptime_seconds": uptime,
                "components": {
                    "dns_listening": True,
                    "proxy_listening": True,
                    "system_dns_applied": True,
                    "system_proxy_applied": True,
                    "kill_switch_active": False,
                },
                "counters": {**self.sent, "uptime": uptime},
                "last_errors": [],
            },
        )
        res.raise_for_status()

    async def send_batch(self, events: list[dict[str, Any]]) -> None:
        body = gzip.compress(json.dumps({"events": events}).encode())
        res = await self.client.post(
            "/api/v1/engine/events",
            content=body,
            headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
        )
        res.raise_for_status()
        result = res.json()
        for key in self.sent:
            self.sent[key] += int(result[key])

    async def listen(self) -> None:
        """SSE listener; on any error the caller's polling loop keeps the world fresh."""
        async with self.client.stream("GET", "/api/v1/engine/stream", timeout=None) as res:
            event = ""
            async for line in res.aiter_lines():
                if line.startswith("event:"):
                    event = line.split(":", 1)[1].strip()
                elif line.startswith("data:") and event:
                    data = json.loads(line.split(":", 1)[1])
                    if event == "config_changed":
                        self.out(f"[stream] config_changed -> v{data['version']}")
                        await self.pull_config()
                        await self.heartbeat()  # report the applied version right away (no drift window)
                    elif event == "blocklist_changed":
                        self.out(f"[stream] blocklist_changed {data['applies_to']} -> v{data['version']}")
                        await self.pull_blocklist(data["applies_to"])
                        await self.heartbeat()
                    elif event == "hello":
                        self.out(f"[stream] connected: {data}")

    async def backfill(self, hours: float, events_per_hour: int = 2000, batch: int = 2000) -> int:
        """Send `hours` of history (timestamps spread over the past) so charts have data right away."""
        total = int(hours * events_per_hour)
        spread = timedelta(hours=hours)
        sent = 0
        while sent < total:
            n = min(batch, total - sent)
            await self.send_batch(generate_events(self.rng, n, self.world, spread=spread))
            sent += n
        self.out(f"[backfill] {sent} events over the last {hours:g} h")
        return sent

    async def run(self) -> dict[str, int]:
        await self.pull_config()
        await self.pull_blocklist("dns")
        await self.pull_blocklist("proxy")
        await self.heartbeat()
        # Listen first: config changes made during a long backfill are applied (and reported) at once.
        listener = asyncio.create_task(self._listen_forever())
        if self.backfill_hours > 0:
            await self.backfill(self.backfill_hours)
        last_beat = last_poll = time.monotonic()
        carry = 0.0
        try:
            while self.duration is None or time.monotonic() - self.started < self.duration:
                await asyncio.sleep(1.0)
                carry += self.rate
                n = int(carry)
                carry -= n
                if n:
                    await self.send_batch(generate_events(self.rng, n, self.world))
                now = time.monotonic()
                if now - last_beat >= 10:
                    await self.heartbeat()
                    last_beat = now
                if listener.done() and now - last_poll >= 30:  # stream dropped: poll every 30 s
                    await self.pull_config()
                    last_poll = now
            await self.heartbeat()
        finally:
            listener.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await listener
        self.out(f"[done] sent: {self.sent}")
        return self.sent

    async def _listen_forever(self) -> None:
        while True:
            try:
                await self.listen()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.out(f"[stream] disconnected ({type(exc).__name__}); retrying in 5 s, polling meanwhile")
            await asyncio.sleep(5)


REAL_DATA_FLAG = "--i-know-this-is-real"


def demo_guard_error(settings: Settings, *, force: bool) -> str | None:
    """Refuse to feed simulated traffic into a real installation (Step 5a).

    The simulator only runs when DATA_DIR is a folder named `demo` (and DATABASE_URL, if set, points
    inside it), unless the caller passes --i-know-this-is-real."""
    if force:
        return None
    data_dir = settings.data_dir
    if data_dir.name.lower() != "demo":
        return (
            f"Refusing to run: DATA_DIR is {data_dir}, not a folder named 'demo'. The fake engine writes "
            f"simulated events. Use `pnpm demo` (DATA_DIR=data/demo), or pass {REAL_DATA_FLAG}."
        )
    if (
        settings.database_url
        and data_dir.as_posix().lower() not in settings.database_url.replace("\\", "/").lower()
    ):
        return (
            f"Refusing to run: DATABASE_URL points outside DATA_DIR ({data_dir}). "
            f"Pass {REAL_DATA_FLAG} to override."
        )
    return None


async def run_fake_engine(
    base_url: str,
    token: str,
    *,
    rate: float,
    duration: float | None,
    seed: int | None,
    backfill_hours: float = 0,
) -> dict[str, int]:
    engine = FakeEngine(
        base_url, token, rate=rate, duration=duration, seed=seed, backfill_hours=backfill_hours
    )
    try:
        return await engine.run()
    finally:
        await engine.close()


def main(argv: Sequence[str] | None = None) -> None:  # pragma: no cover - thin CLI wrapper
    import argparse

    from sentinel_api.core.config import load_settings

    parser = argparse.ArgumentParser(description="SentinelProxy fake engine (dev/demo data source)")
    parser.add_argument("--url", default=f"http://127.0.0.1:{ports().api}")
    parser.add_argument("--rate", type=float, default=20.0, help="events per second")
    parser.add_argument("--duration", type=float, default=None, help="seconds (default: run until Ctrl+C)")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument(REAL_DATA_FLAG, dest="real", action="store_true", help="allow a non-demo DATA_DIR")
    args = parser.parse_args(argv)
    settings = load_settings()
    if error := demo_guard_error(settings, force=args.real):
        raise SystemExit(error)
    if settings.engine_api_token is None:
        raise SystemExit("ENGINE_API_TOKEN is not set in .env (run `pnpm secrets:generate`)")
    asyncio.run(
        run_fake_engine(
            args.url,
            settings.engine_api_token.get_secret_value(),
            rate=args.rate,
            duration=args.duration,
            seed=args.seed,
        )
    )
