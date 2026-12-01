"""In-process async pub/sub (single API process).

`publish` never blocks and never awaits: each subscriber has a bounded queue. When a subscriber's
queue is full it is flagged `overflowed` (its WebSocket handler then disconnects it); publishers and
other subscribers are never slowed down by a slow client.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Final

from sentinel_api.core.clock import clock

CHANNELS: Final = frozenset({"live.dns", "live.proxy", "engine.status", "jobs", "config", "adaptive"})
# Internal channel for the engine SSE stream (config_changed / blocklist_changed).
ENGINE_CHANNEL: Final = "engine.control"
DEFAULT_QUEUE_SIZE: Final = 2000


@dataclass(eq=False)
class Subscriber:
    channels: set[str]
    queue: asyncio.Queue[dict[str, Any]] = field(default_factory=lambda: asyncio.Queue(DEFAULT_QUEUE_SIZE))
    overflowed: bool = False
    delivered: int = 0


class Hub:
    def __init__(self, queue_size: int = DEFAULT_QUEUE_SIZE) -> None:
        self._subscribers: set[Subscriber] = set()
        self.queue_size = queue_size
        self.published = 0

    def subscribe(self, channels: set[str]) -> Subscriber:
        sub = Subscriber(channels=set(channels), queue=asyncio.Queue(self.queue_size))
        self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        self._subscribers.discard(sub)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def publish(self, channel: str, data: dict[str, Any]) -> None:
        message = {"channel": channel, "ts": clock.now().isoformat(), "data": data}
        self.published += 1
        for sub in list(self._subscribers):
            if channel not in sub.channels or sub.overflowed:
                continue
            try:
                sub.queue.put_nowait(message)
            except asyncio.QueueFull:
                sub.overflowed = True  # the consumer is too slow; its handler disconnects it
