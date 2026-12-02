"""Import v1 engine configuration (READ-ONLY, idempotent, additive).

v1 files (docs/AUDIT.md section 4), all optional:
  data/dns/config.json                {enabled, selectedUpstreams, customUpstreams, loadBalancing,
                                      globalSafeSearch}
  data/dns/custom-upstreams.txt       one IPv4 per line
  data/dns/policies.json              {enforcement:{outOfSchedule}, defaults:{kids|guest|work:{...}},
                                      assignments:[...]}
  data/dns/adaptive-suggestions.json  {settings:{...}, suggestions:{domain:{...}}, ignored:{...}}
  data/blocklist.db                   table blocklist(domain, type 'proxy'|'dns',
                                      source 'manual'|'file:<name>')
v1 had no proxy/system settings files (its proxy port and MITM were hard-coded), so those keep v2 defaults.

Rules: settings documents are imported only if the v2 document does not exist yet (v2 edits are never
overwritten); rows are matched by natural keys and skipped when present. Invalid data is reported,
never fatal. Old files are opened read-only and never modified.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.domains import ListFormat, try_normalize
from sentinel_api.models.config import (
    AdaptiveSuggestion,
    AppliesTo,
    BlocklistEntry,
    BlocklistSource,
    DeviceAssignment,
    DnsUpstream,
    PolicyProfile,
    ScheduleAction,
    SettingsDocument,
    SuggestionStatus,
    UpstreamProtocol,
)
from sentinel_api.schemas.config import (
    WEEKDAYS,
    AdaptiveSettings,
    DnsSettings,
    SafeSearchSettings,
    TimeWindow,
    WeeklySchedule,
)
from sentinel_api.schemas.config import _ip as validate_ip  # same rule as API input
from sentinel_api.services.mac_service import InvalidMacError, normalize_mac

V1_DEFAULT_UPSTREAMS = ("185.228.168.10", "185.228.169.11")  # dns_server.js default (CleanBrowsing)
BLOCKLIST_CHUNK = 5000
_JS_DAY_TO_KEY = {0: "sun", 1: "mon", 2: "tue", 3: "wed", 4: "thu", 5: "fri", 6: "sat"}
_schedule_adapter: TypeAdapter[dict[str, list[TimeWindow]]] = TypeAdapter(WeeklySchedule)


@dataclass
class ConfigImportReport:
    dns_settings: str = "not found"
    safesearch: str = "not found"
    adaptive_settings: str = "not found"
    upstreams_imported: int = 0
    upstreams_present: int = 0
    profiles_created: int = 0
    profiles_updated: int = 0
    assignments_imported: int = 0
    assignments_present: int = 0
    suggestions_imported: int = 0
    ignored_imported: int = 0
    suggestions_present: int = 0
    blocklist_rows: int = 0
    blocklist_imported: int = 0
    blocklist_present: int = 0
    blocklist_invalid: int = 0
    sources_created: int = 0
    notes: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # written to the skipped-report file

    @property
    def changed(self) -> bool:
        return any(
            (
                self.upstreams_imported,
                self.profiles_created,
                self.profiles_updated,
                self.assignments_imported,
                self.suggestions_imported,
                self.ignored_imported,
                self.blocklist_imported,
                self.sources_created,
            )
        ) or "imported" in (self.dns_settings, self.safesearch, self.adaptive_settings)

    def counts(self) -> dict[str, int]:
        return {k: v for k, v in self.__dict__.items() if isinstance(v, int)}


def _read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:  # read-only
        return json.load(handle)


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


async def _put_settings_if_absent(db: AsyncSession, key: str, value: dict[str, Any]) -> bool:
    if await db.get(SettingsDocument, key) is not None:
        return False
    db.add(SettingsDocument(key=key, value=value, updated_at=clock.now()))
    return True


# ------------------------------------------------------------------ DNS


async def _import_dns(db: AsyncSession, dns_dir: Path, report: ConfigImportReport) -> None:
    config_path = dns_dir / "config.json"
    config: dict[str, Any] = {}
    if config_path.is_file():
        try:
            config = _read_json(config_path)
        except (OSError, ValueError) as exc:
            report.skipped.append(f"dns/config.json unreadable: {exc}")
    selected = (
        [str(ip) for ip in config.get("selectedUpstreams", [])] if config else list(V1_DEFAULT_UPSTREAMS)
    )
    if not config:
        report.notes.append(
            "dns/config.json not found: imported v1's built-in default upstreams (CleanBrowsing)"
        )
    custom = [str(ip) for ip in config.get("customUpstreams", [])]
    custom_file = dns_dir / "custom-upstreams.txt"
    if custom_file.is_file():
        with custom_file.open("r", encoding="utf-8") as handle:
            custom += [line.strip() for line in handle if line.strip() and not line.startswith("#")]
    if config.get("loadBalancing"):
        report.notes.append(f"v1 loadBalancing={config['loadBalancing']!r} dropped (dead code, AUDIT #40)")

    if config:
        dns = DnsSettings(enabled=bool(config.get("enabled", True)))
        imported = await _put_settings_if_absent(db, "dns", dns.model_dump(mode="json"))
        report.dns_settings = "imported" if imported else "kept existing v2 settings"
        safesearch = SafeSearchSettings(enabled=config.get("globalSafeSearch", True) is not False)
        imported = await _put_settings_if_absent(db, "safesearch", safesearch.model_dump(mode="json"))
        report.safesearch = "imported" if imported else "kept existing v2 settings"

    ordered = [(ip, True, "v1 upstream") for ip in selected] + [
        (ip, True, "v1 custom upstream") for ip in custom
    ]
    seen: set[str] = set()
    for index, (raw, selected_flag, label) in enumerate(ordered):
        try:
            address = validate_ip(raw)
        except ValueError:
            report.skipped.append(f"upstream {raw!r}: not a valid IP address")
            continue
        if address in seen:
            continue
        seen.add(address)
        exists = await db.scalar(
            select(DnsUpstream.id).where(
                DnsUpstream.address == address,
                DnsUpstream.port == 53,
                DnsUpstream.protocol == UpstreamProtocol.UDP,
            )
        )
        if exists is not None:
            report.upstreams_present += 1
            continue
        db.add(
            DnsUpstream(
                name=f"{label} {address}"[:64],
                address=address,
                port=53,
                protocol=UpstreamProtocol.UDP,
                priority=(index + 1) * 10,
                enabled=True,
                selected=selected_flag,
                created_at=clock.now(),
                updated_at=clock.now(),
            )
        )
        report.upstreams_imported += 1


# ------------------------------------------------------------------ policies


def _hhmm(value: Any) -> int | None:
    if not isinstance(value, str) or ":" not in value:
        return None
    hours, _, minutes = value.partition(":")
    if not (hours.isdigit() and minutes.isdigit()):
        return None
    total = int(hours) * 60 + int(minutes)
    return total if 0 <= int(hours) <= 23 and 0 <= int(minutes) <= 59 else None


def _fmt(total: int) -> str:
    return f"{total // 60:02d}:{total % 60:02d}"


def convert_v1_schedule(slots: list[dict[str, Any]]) -> dict[str, list[TimeWindow]]:
    """v1 slots {days:[0-6, Sun=0] (empty = every day), start, end} -> v2 weekly windows.
    start==end means all day; start>end wraps past midnight (split over two days). Overlaps merged."""
    per_day: dict[str, list[tuple[int, int]]] = {day: [] for day in WEEKDAYS}
    for slot in slots:
        start, end = _hhmm(slot.get("start")), _hhmm(slot.get("end"))
        if start is None or end is None:
            raise ValueError(f"invalid time in slot {slot!r}")
        days = slot.get("days") or list(range(7))
        for js_day in days:
            if js_day not in _JS_DAY_TO_KEY:
                raise ValueError(f"invalid day {js_day!r}")
            key = _JS_DAY_TO_KEY[js_day]
            if start == end:
                per_day[key].append((0, 1440))
            elif start < end:
                per_day[key].append((start, end))
            else:
                next_key = _JS_DAY_TO_KEY[(js_day + 1) % 7]
                per_day[key].append((start, 1440))
                if end > 0:
                    per_day[next_key].append((0, end))
    result: dict[str, list[dict[str, str]]] = {}
    for day, windows in per_day.items():
        merged: list[list[int]] = []
        for s, e in sorted(windows):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        if merged:
            result[day] = [{"start": _fmt(s), "end": "24:00" if e == 1440 else _fmt(e)} for s, e in merged]
    return _schedule_adapter.validate_python(result)


_V1_FLAG_MAP = {
    "safeSearch": "safe_search",
    "blockTrackers": "block_trackers",
    "blockSuspiciousTlds": "block_suspicious_tlds",
}


async def _import_policies(db: AsyncSession, dns_dir: Path, report: ConfigImportReport) -> None:
    path = dns_dir / "policies.json"
    if not path.is_file():
        report.notes.append("dns/policies.json not found: built-in profiles kept, no device assignments")
        return
    try:
        data = _read_json(path)
    except (OSError, ValueError) as exc:
        report.skipped.append(f"dns/policies.json unreadable: {exc}")
        return
    out_action = (
        ScheduleAction.BLOCK
        if (data.get("enforcement") or {}).get("outOfSchedule", "block") == "block"
        else ScheduleAction.ALLOW
    )
    builtins = {
        p.name.lower(): p
        for p in (await db.scalars(select(PolicyProfile).where(PolicyProfile.builtin.is_(True)))).all()
    }

    for mode, flags in (data.get("defaults") or {}).items():
        profile = builtins.get(str(mode).lower())
        if profile is None or not isinstance(flags, dict):
            report.skipped.append(f"policy defaults for unknown mode {mode!r}")
            continue
        if profile.updated_at != profile.created_at:
            report.notes.append(
                f"built-in profile {profile.name!r} was edited in v2; v1 defaults not applied"
            )
            continue
        new_values: dict[str, Any] = {_V1_FLAG_MAP[k]: bool(v) for k, v in flags.items() if k in _V1_FLAG_MAP}
        new_values["out_of_schedule_action"] = out_action
        if any(getattr(profile, k) != v for k, v in new_values.items()):
            for k, v in new_values.items():
                setattr(profile, k, v)
            profile.updated_at = clock.now()
            report.profiles_updated += 1

    for item in data.get("assignments") or []:
        try:
            mac = normalize_mac(str(item.get("mac", "")))
        except InvalidMacError as exc:
            report.skipped.append(f"policy assignment {item.get('mac')!r}: {exc}")
            continue
        if await db.scalar(select(DeviceAssignment.id).where(DeviceAssignment.mac == mac)) is not None:
            report.assignments_present += 1
            continue
        mode = str(item.get("mode") or "guest").lower()
        base = builtins.get(mode) or builtins.get("guest")
        if base is None:  # pragma: no cover - built-ins are seeded by the migration
            report.skipped.append(f"policy assignment {mac}: no built-in profile {mode!r}")
            continue
        overrides = {
            _V1_FLAG_MAP[k]: bool(v) for k, v in (item.get("settings") or {}).items() if k in _V1_FLAG_MAP
        }
        schedule_slots = item.get("schedule") or []
        profile = base
        if overrides or schedule_slots:
            try:
                schedule = convert_v1_schedule(schedule_slots)
            except (ValueError, ValidationError) as exc:
                report.skipped.append(
                    f"policy assignment {mac}: invalid schedule ({str(exc).splitlines()[0]})"
                )
                continue
            name = f"v1-{mac.replace(':', '')}"
            profile = await db.scalar(
                select(PolicyProfile).where(PolicyProfile.name == name)
            ) or PolicyProfile(
                name=name,
                builtin=False,
                description=f"Imported from v1 ({mode} + per-device overrides)",
                safe_search=overrides.get("safe_search", base.safe_search),
                block_trackers=overrides.get("block_trackers", base.block_trackers),
                block_suspicious_tlds=overrides.get("block_suspicious_tlds", base.block_suspicious_tlds),
                blocked_categories=[],
                blocked_domains=[],
                schedule={day: [w.model_dump() for w in windows] for day, windows in schedule.items()},
                timezone=base.timezone,
                out_of_schedule_action=out_action,
                created_at=clock.now(),
                updated_at=clock.now(),
            )
            if profile.id is None:
                db.add(profile)
                await db.flush()
                report.profiles_created += 1
        db.add(
            DeviceAssignment(
                mac=mac,
                ip=None,
                label="imported from v1",
                profile_id=profile.id,
                privacy_shield=bool(item.get("privacyShield")),
                created_at=clock.now(),
                updated_at=clock.now(),
            )
        )
        report.assignments_imported += 1


# ------------------------------------------------------------------ adaptive


async def _import_adaptive(db: AsyncSession, dns_dir: Path, report: ConfigImportReport) -> None:
    path = dns_dir / "adaptive-suggestions.json"
    if not path.is_file():
        return
    try:
        data = _read_json(path)
    except (OSError, ValueError) as exc:
        report.skipped.append(f"dns/adaptive-suggestions.json unreadable: {exc}")
        return
    v1 = data.get("settings") or {}
    candidate = {
        "nxdomain_window_minutes": v1.get("nxdomainWindowMinutes", 10),
        "nxdomain_threshold": v1.get("nxdomainThreshold", 5),
        "suspicious_tlds": v1.get("suspiciousTlds", []),
        "tracker_keywords": [str(k).lower() for k in v1.get("trackerPatterns", [])],
    }
    try:
        settings = AdaptiveSettings.model_validate(candidate)
    except ValidationError as exc:
        report.skipped.append(f"adaptive settings invalid, v2 defaults kept ({exc.error_count()} error(s))")
    else:
        imported = await _put_settings_if_absent(db, "adaptive", settings.model_dump(mode="json"))
        report.adaptive_settings = "imported" if imported else "kept existing v2 settings"

    groups = (
        (data.get("suggestions") or {}, SuggestionStatus.PENDING),
        (data.get("ignored") or {}, SuggestionStatus.DISMISSED),
    )
    for items, status in groups:
        for raw_domain, info in items.items():
            domain = try_normalize(str(raw_domain))
            if domain is None:
                report.skipped.append(f"adaptive {status.value} {str(raw_domain)[:100]!r}: invalid domain")
                continue
            if (
                await db.scalar(select(AdaptiveSuggestion.id).where(AdaptiveSuggestion.domain == domain))
                is not None
            ):
                report.suggestions_present += 1
                continue
            info = info if isinstance(info, dict) else {}
            first = _ts(info.get("firstSeen")) or _ts(info.get("ignoredAt")) or clock.now()
            db.add(
                AdaptiveSuggestion(
                    domain=domain,
                    reasons=[str(r) for r in info.get("reasons", [])]
                    or ([str(info["reason"])] if info.get("reason") else []),
                    score=int(info.get("score", 0) or 0),
                    count=int(info.get("occurrences", 0) or 0),
                    details=info.get("details") if isinstance(info.get("details"), dict) else {},
                    first_seen=first,
                    last_seen=_ts(info.get("lastSeen")) or first,
                    status=status,
                    decided_at=_ts(info.get("ignoredAt")) if status is SuggestionStatus.DISMISSED else None,
                )
            )
            if status is SuggestionStatus.PENDING:
                report.suggestions_imported += 1
            else:
                report.ignored_imported += 1


# ------------------------------------------------------------------ blocklist.db


async def _source_for(
    db: AsyncSession,
    v1_source: str,
    applies_to: AppliesTo,
    cache: dict[tuple[str, str], int],
    report: ConfigImportReport,
) -> int:
    key = (v1_source, applies_to.value)
    if key in cache:
        return cache[key]
    name = f"v1 {applies_to.value}: {v1_source.removeprefix('file:')}"[:64]
    source = await db.scalar(select(BlocklistSource).where(BlocklistSource.name == name))
    if source is None:
        source = BlocklistSource(
            name=name,
            url=None,
            format=ListFormat.DOMAINS.value,
            applies_to=applies_to,
            enabled=True,
            entry_count=0,
            created_at=clock.now(),
            updated_at=clock.now(),
        )
        db.add(source)
        await db.flush()
        report.sources_created += 1
    cache[key] = source.id
    return source.id


async def _import_blocklist(db: AsyncSession, data_dir: Path, report: ConfigImportReport) -> None:
    path = data_dir / "blocklist.db"
    if not path.is_file():
        report.notes.append("blocklist.db not found")
        return
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "blocklist" not in tables:
            report.skipped.append("blocklist.db has no 'blocklist' table")
            return
        cursor = conn.execute("SELECT domain, type, source FROM blocklist ORDER BY id")
        sources: dict[tuple[str, str], int] = {}
        touched_sources: set[int] = set()
        while rows := cursor.fetchmany(BLOCKLIST_CHUNK):
            report.blocklist_rows += len(rows)
            custom_rows: list[dict[str, Any]] = []
            source_rows: list[dict[str, Any]] = []
            now = clock.now()
            for raw_domain, raw_type, raw_source in rows:
                domain = try_normalize(str(raw_domain or ""))
                if domain is None:
                    report.blocklist_invalid += 1
                    report.skipped.append(
                        f"blocklist {raw_type}/{raw_source}: invalid domain {str(raw_domain)[:100]!r}"
                    )
                    continue
                applies_to = AppliesTo.PROXY if raw_type == "proxy" else AppliesTo.DNS
                src = str(raw_source or "manual")
                row = {
                    "domain": domain,
                    "applies_to": applies_to,
                    "comment": "imported from v1",
                    "created_by_user_id": None,
                    "created_at": now,
                    "last_job_id": None,
                }
                if src == "manual":
                    custom_rows.append({**row, "source_id": None})
                else:
                    source_id = await _source_for(db, src, applies_to, sources, report)
                    touched_sources.add(source_id)
                    source_rows.append({**row, "source_id": source_id})
            for batch, where, elements in (
                (custom_rows, BlocklistEntry.source_id.is_(None), ["domain", "applies_to"]),
                (source_rows, BlocklistEntry.source_id.is_not(None), ["source_id", "domain"]),
            ):
                if batch:
                    stmt = (
                        sqlite_insert(BlocklistEntry)
                        .values(batch)
                        .on_conflict_do_nothing(index_elements=elements, index_where=where)
                    )
                    inserted = int(getattr(await db.execute(stmt), "rowcount", 0) or 0)
                    report.blocklist_imported += inserted
                    report.blocklist_present += len(batch) - inserted
            await db.commit()  # per-chunk transaction
        for source_id in touched_sources:
            source = await db.get(BlocklistSource, source_id)
            if source is not None:
                source.entry_count = int(
                    await db.scalar(
                        select(func.count(BlocklistEntry.id)).where(BlocklistEntry.source_id == source_id)
                    )
                    or 0
                )
    finally:
        conn.close()


async def import_config(db: AsyncSession, data_dir: Path) -> ConfigImportReport:
    report = ConfigImportReport()
    dns_dir = data_dir / "dns"
    await _import_dns(db, dns_dir, report)
    await _import_policies(db, dns_dir, report)
    await _import_adaptive(db, dns_dir, report)
    await _import_blocklist(db, data_dir, report)
    report.notes.append(
        "proxy/system: v1 had no settings files (its proxy port and MITM were hard-coded); v2 defaults kept"
    )
    return report
