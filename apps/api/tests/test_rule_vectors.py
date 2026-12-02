"""Shared rule vectors (shared/test-vectors/rules.json). The engine's Vitest suite checks the same file;
both implementations must agree on every vector."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sentinel_api.core.domains import candidate_parents, try_normalize
from sentinel_api.core.heuristics import NxBurstWindow, match_suspicious_tld, match_tracker_keyword
from sentinel_api.core.schedule import is_allowed

VECTORS: dict[str, Any] = json.loads(
    (Path(__file__).resolve().parents[3] / "shared" / "test-vectors" / "rules.json").read_text(
        encoding="utf-8"
    )
)


def _qname(raw: str) -> str:
    """How a DNS query name is prepared for matching: lower-case, one trailing dot removed."""
    value = raw.lower()
    return value[:-1] if value.endswith(".") else value


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_vector_count() -> None:
    total = (
        len(VECTORS["normalize"])
        + len(VECTORS["tracker"])
        + len(VECTORS["tld"])
        + sum(len(g["cases"]) for g in VECTORS["blocklist"])
        + len(VECTORS["schedule"])
        + sum(len(n["hits"]) for n in VECTORS["nx_burst"])
    )
    assert total >= 150


@pytest.mark.parametrize("v", VECTORS["normalize"], ids=lambda v: repr(v["input"])[:40])
def test_normalize(v: dict[str, Any]) -> None:
    assert try_normalize(v["input"]) == v["expected"]


@pytest.mark.parametrize("v", VECTORS["tracker"], ids=lambda v: f"{v['domain']}:{v['keywords'][:2]}")
def test_tracker(v: dict[str, Any]) -> None:
    assert match_tracker_keyword(v["domain"], v["keywords"]) == v["expected"]


@pytest.mark.parametrize("v", VECTORS["tld"], ids=lambda v: v["domain"])
def test_tld(v: dict[str, Any]) -> None:
    assert match_suspicious_tld(v["domain"], v["tlds"]) == v["expected"]


def _blocklist_cases() -> list[tuple[list[str], dict[str, Any]]]:
    return [(g["entries"], c) for g in VECTORS["blocklist"] for c in g["cases"]]


@pytest.mark.parametrize(
    ("entries", "case"), _blocklist_cases(), ids=lambda x: x["domain"] if isinstance(x, dict) else ""
)
def test_blocklist_suffix(entries: list[str], case: dict[str, Any]) -> None:
    host = _qname(case["domain"])
    entry_set = set(entries)
    match = next((p for p in candidate_parents(host) if p in entry_set), None)
    assert match == case["expected"]


@pytest.mark.parametrize("v", VECTORS["schedule"], ids=lambda v: v["name"])
def test_schedule(v: dict[str, Any]) -> None:
    assert is_allowed(v["schedule"], v["timezone"], _ts(v["at"])) is v["expected"]


@pytest.mark.parametrize("v", VECTORS["nx_burst"], ids=lambda v: v["name"])
def test_nx_burst(v: dict[str, Any]) -> None:
    window = NxBurstWindow(max_names=v["max_names"])
    got = [
        window.hit(h["name"], _ts(h["ts"]), timedelta(minutes=v["window_minutes"]), v["threshold"])
        for h in v["hits"]
    ]
    assert got == v["expected"]
