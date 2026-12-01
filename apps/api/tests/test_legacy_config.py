"""import-legacy for v1 configuration: fixture copies of every v1 file (schemas from docs/AUDIT.md)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.config import (
    AdaptiveSuggestion,
    BlocklistEntry,
    BlocklistSource,
    DeviceAssignment,
    DnsUpstream,
    PolicyProfile,
    SettingsDocument,
    SuggestionStatus,
)
from sentinel_api.services.config_service import get_version
from sentinel_api.services.legacy_config_import import convert_v1_schedule
from sentinel_api.services.legacy_import import import_legacy
from tests.test_legacy_cli import V1_SCHEMA

V1_BLOCKLIST_SCHEMA = """
CREATE TABLE blocklist (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, type TEXT NOT NULL,
  source TEXT DEFAULT 'manual', added_at DATETIME DEFAULT CURRENT_TIMESTAMP, UNIQUE(domain, type));
"""


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def v1_dir(tmp_path: Path) -> Path:
    root = tmp_path / "v1data"
    (root / "dns").mkdir(parents=True)
    sqlite3.connect(root / "users.db").executescript(V1_SCHEMA)  # users part is covered elsewhere

    _write_json(
        root / "dns" / "config.json",
        {
            "enabled": False,
            "selectedUpstreams": ["1.1.1.1", "9.9.9.9", "not-an-ip"],
            "customUpstreams": ["8.8.8.8"],
            "loadBalancing": "smart",
            "globalSafeSearch": False,
        },
    )
    (root / "dns" / "custom-upstreams.txt").write_text(
        "# Custom DNS Upstreams\n8.8.4.4\n8.8.8.8\n", encoding="utf-8"
    )
    _write_json(
        root / "dns" / "policies.json",
        {
            "enforcement": {"outOfSchedule": "block"},
            "defaults": {
                "kids": {"safeSearch": True, "blockTrackers": False, "blockSuspiciousTlds": True},
                "martian": {"safeSearch": True},
            },
            "assignments": [
                {"mac": "AA-BB-CC-00-00-01", "mode": "kids", "schedule": [], "privacyShield": True},
                {
                    "mac": "aa:bb:cc:00:00:02",
                    "mode": "guest",
                    "privacyShield": False,
                    "schedule": [
                        {"days": [1, 2], "start": "22:00", "end": "6:30"},
                        {"days": [], "start": "9:00", "end": "9:00"},
                    ],
                    "settings": {"blockTrackers": False},
                },
                {"mac": "not-a-mac", "mode": "work"},
                {
                    "mac": "aa:bb:cc:00:00:03",
                    "mode": "work",
                    "schedule": [{"days": [9], "start": "08:00", "end": "09:00"}],
                },
            ],
        },
    )
    _write_json(
        root / "dns" / "adaptive-suggestions.json",
        {
            "settings": {
                "nxdomainWindowMinutes": 15,
                "nxdomainThreshold": 3,
                "suspiciousTlds": [".zip", ".top"],
                "trackerPatterns": ["ads", "Track"],
            },
            "suggestions": {
                "nx.bad.example": {
                    "domain": "nx.bad.example",
                    "score": 4,
                    "reasons": ["nxdomainSpike"],
                    "occurrences": 4,
                    "firstSeen": "2026-07-01T10:00:00.000Z",
                    "lastSeen": "2026-07-02T10:00:00.000Z",
                    "details": {"count": 6},
                },
                "bad domain!": {"domain": "bad domain!", "score": 1, "reasons": ["trackerPattern"]},
            },
            "ignored": {
                "downloads.example.com": {"ignoredAt": "2026-07-03T00:00:00.000Z", "reason": "dismissed"}
            },
        },
    )
    conn = sqlite3.connect(root / "blocklist.db")
    conn.executescript(V1_BLOCKLIST_SCHEMA)
    conn.executemany(
        "INSERT INTO blocklist (domain, type, source) VALUES (?, ?, ?)",
        [
            ("ads.example", "dns", "manual"),
            ("ads.example", "proxy", "manual"),
            ("Tracker.Example", "dns", "manual"),
            ("bad domain", "dns", "manual"),
            ("1.2.3.4", "proxy", "manual"),
            ("x.example", "dns", "file:hosts.txt"),
            ("y.example", "dns", "file:hosts.txt"),
            ("y.example", "proxy", "file:hosts.txt"),
            ("-bad-.example", "dns", "file:hosts.txt"),
        ],
    )
    conn.commit()
    conn.close()
    return root


def _digests(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


async def test_import_v1_config(db: AsyncSession, v1_dir: Path, tmp_path: Path) -> None:
    before = _digests(v1_dir)
    v0, _ = await get_version(db)
    report = await import_legacy(db, v1_dir, report_dir=tmp_path / "reports")
    cfg = report.config
    assert cfg is not None

    # DNS
    assert cfg.dns_settings == "imported" and cfg.safesearch == "imported"
    docs = {d.key: d.value for d in (await db.scalars(select(SettingsDocument))).all()}
    assert docs["dns"]["enabled"] is False and docs["safesearch"]["enabled"] is False
    ups = (await db.scalars(select(DnsUpstream).order_by(DnsUpstream.priority))).all()
    assert [u.address for u in ups] == ["1.1.1.1", "9.9.9.9", "8.8.8.8", "8.8.4.4"]
    assert cfg.upstreams_imported == 4
    assert any("loadBalancing" in n for n in cfg.notes)

    # Policies
    kids = await db.scalar(select(PolicyProfile).where(PolicyProfile.name == "kids"))
    assert kids is not None and kids.block_trackers is False and kids.safe_search is True
    assert cfg.profiles_updated == 1
    devices = {d.mac: d for d in (await db.scalars(select(DeviceAssignment))).all()}
    assert set(devices) == {"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"}
    assert (
        devices["aa:bb:cc:00:00:01"].privacy_shield is True
        and devices["aa:bb:cc:00:00:01"].profile_id == kids.id
    )
    custom = await db.get(PolicyProfile, devices["aa:bb:cc:00:00:02"].profile_id)
    assert custom is not None and custom.name == "v1-aabbcc000002" and custom.block_trackers is False
    assert custom.schedule["mon"] == [{"start": "00:00", "end": "24:00"}]  # all-day slot absorbs 22:00-24:00
    assert custom.schedule["wed"] == [{"start": "00:00", "end": "24:00"}]  # wrap from tue + all day
    assert cfg.profiles_created == 1 and cfg.assignments_imported == 2

    # Adaptive
    assert docs["adaptive"]["nxdomain_threshold"] == 3 and docs["adaptive"]["suspicious_tlds"] == [
        "zip",
        "top",
    ]
    assert docs["adaptive"]["tracker_keywords"] == ["ads", "track"]
    sugg = {s.domain: s for s in (await db.scalars(select(AdaptiveSuggestion))).all()}
    assert sugg["nx.bad.example"].status is SuggestionStatus.PENDING and sugg["nx.bad.example"].count == 4
    assert sugg["downloads.example.com"].status is SuggestionStatus.DISMISSED
    assert cfg.suggestions_imported == 1 and cfg.ignored_imported == 1

    # Blocklist
    assert cfg.blocklist_rows == 9 and cfg.blocklist_imported == 6 and cfg.blocklist_invalid == 3
    custom_entries = (
        await db.scalars(select(BlocklistEntry).where(BlocklistEntry.source_id.is_(None)))
    ).all()
    assert sorted((e.domain, e.applies_to.value) for e in custom_entries) == [
        ("ads.example", "dns"),
        ("ads.example", "proxy"),
        ("tracker.example", "dns"),
    ]
    sources = {s.name: s for s in (await db.scalars(select(BlocklistSource))).all()}
    assert set(sources) == {"v1 dns: hosts.txt", "v1 proxy: hosts.txt"}
    assert sources["v1 dns: hosts.txt"].entry_count == 2 and sources["v1 proxy: hosts.txt"].entry_count == 1

    # Skipped report + one version bump + old files untouched
    assert report.skipped_report is not None
    text = report.skipped_report.read_text(encoding="utf-8")
    for fragment in (
        "bad domain",
        "1.2.3.4",
        "-bad-.example",
        "not-a-mac",
        "not-an-ip",
        "invalid day",
        "martian",
    ):
        assert fragment in text, fragment
    v1, _ = await get_version(db)
    assert v1 == v0 + 1
    assert _digests(v1_dir) == before

    # Idempotent: nothing new, no bump
    again = await import_legacy(db, v1_dir, report_dir=tmp_path / "reports")
    c2 = again.config
    assert c2 is not None
    assert (
        c2.upstreams_imported,
        c2.assignments_imported,
        c2.suggestions_imported,
        c2.blocklist_imported,
    ) == (0, 0, 0, 0)
    assert c2.upstreams_present == 4 and c2.assignments_present == 2 and c2.blocklist_present == 6
    assert c2.dns_settings == "kept existing v2 settings"
    assert (await get_version(db))[0] == v1


async def test_import_without_config_files_uses_v1_defaults(db: AsyncSession, tmp_path: Path) -> None:
    root = tmp_path / "bare"
    root.mkdir()
    sqlite3.connect(root / "users.db").executescript(V1_SCHEMA)
    report = await import_legacy(db, root, report_dir=None)
    cfg = report.config
    assert cfg is not None and cfg.upstreams_imported == 2
    addresses = sorted(u.address for u in (await db.scalars(select(DnsUpstream))).all())
    assert addresses == ["185.228.168.10", "185.228.169.11"]
    assert any("policies.json not found" in n for n in cfg.notes)
    assert any("blocklist.db not found" in n for n in cfg.notes)
    assert report.skipped_report is None


def test_convert_v1_schedule() -> None:
    schedule = convert_v1_schedule([{"days": [0], "start": "23:00", "end": "1:00"}])
    assert {d: [w.model_dump() for w in ws] for d, ws in schedule.items()} == {
        "sun": [{"start": "23:00", "end": "24:00"}],
        "mon": [{"start": "00:00", "end": "01:00"}],
    }
    overlapping = convert_v1_schedule(
        [{"days": [3], "start": "08:00", "end": "12:00"}, {"days": [3], "start": "11:00", "end": "14:00"}]
    )
    assert [w.model_dump() for w in overlapping["wed"]] == [{"start": "08:00", "end": "14:00"}]
    with pytest.raises(ValueError, match="invalid time"):
        convert_v1_schedule([{"days": [1], "start": "25:00", "end": "26:00"}])
