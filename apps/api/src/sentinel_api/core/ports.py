"""Default ports, read from <repo>/shared/ports.json (the single source of truth for every port)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path

# apps/api/src/sentinel_api/core/ports.py -> parents[5] is the repo root
PORTS_FILE = Path(__file__).resolve().parents[5] / "shared" / "ports.json"


@dataclass(frozen=True, slots=True)
class Ports:
    api: int
    proxy: int
    gateway_https: int
    gateway_http: int
    web_dev: int
    web_e2e: int
    dev_dns: int
    dev_proxy: int
    dev_gateway_https: int
    dev_gateway_http: int
    ollama: int
    api_e2e: int
    dns_production: int


@cache
def ports() -> Ports:
    raw = json.loads(PORTS_FILE.read_text(encoding="utf-8"))
    return Ports(**{k: int(v) for k, v in raw.items() if not k.startswith("_")})
