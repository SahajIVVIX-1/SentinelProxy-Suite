"""Weekly allowed-time windows (pure; the engine implements the same rule in policy/schedule.ts).

A profile's `schedule` maps weekday keys (`mon`..`sun`) to allowed windows `HH:MM`-`HH:MM` in the
profile's IANA timezone; `end` may be `24:00`. A window includes its start minute and excludes its end.
An empty schedule means always allowed; with any window defined, a day without windows is not allowed.
The instant is converted to local wall time first, so DST changes need no special handling.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

WEEKDAY_KEYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _minutes(value: str) -> int:
    hours, minutes = value.split(":")
    return int(hours) * 60 + int(minutes)


def _field(window: Any, name: str) -> str:
    return str(window[name] if isinstance(window, Mapping) else getattr(window, name))


def is_allowed(schedule: Mapping[str, Sequence[Any]], timezone: str, at: datetime) -> bool:
    """True if `at` (an aware datetime) falls inside an allowed window of `schedule`."""
    if not any(schedule.get(day) for day in WEEKDAY_KEYS):
        return True
    local = at.astimezone(ZoneInfo(timezone))
    day = WEEKDAY_KEYS[local.weekday()]
    minute = local.hour * 60 + local.minute
    return any(
        _minutes(_field(w, "start")) <= minute < _minutes(_field(w, "end")) for w in schedule.get(day) or ()
    )
