"""Engine heartbeat, online/offline detection, and desired-vs-actual drift."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.config import Settings
from sentinel_api.core.errors import AppError
from sentinel_api.models.audit_event import AuditResult
from sentinel_api.models.events import EngineStatus
from sentinel_api.models.user import User
from sentinel_api.schemas.config import DnsSettings, KillSwitchMode, ProxySettings, SystemSettings
from sentinel_api.schemas.engine import (
    BlocklistVersions,
    DesiredState,
    DriftItem,
    EngineStatusOut,
    Heartbeat,
    HeartbeatAck,
    HostTrialOut,
)
from sentinel_api.services import audit_service
from sentinel_api.services.config_service import get_settings, get_versions
from sentinel_api.services.context import RequestContext
from sentinel_api.services.hub import Hub


async def _row(db: AsyncSession) -> EngineStatus:
    row = await db.get(EngineStatus, 1)
    if row is None:
        row = EngineStatus(
            id=1,
            applied_blocklist_versions={},
            components={},
            counters={},
            last_errors=[],
            online_state=False,
        )
        db.add(row)
        await db.flush()
    return row


async def desired_state(db: AsyncSession) -> DesiredState:
    config_version, bl_dns, bl_proxy = await get_versions(db)
    return DesiredState(
        config_version=config_version, blocklist_versions=BlocklistVersions(dns=bl_dns, proxy=bl_proxy)
    )


def is_online(row: EngineStatus | None, settings: Settings) -> bool:
    if row is None or row.last_heartbeat_at is None:
        return False
    return (clock.now() - row.last_heartbeat_at).total_seconds() < settings.engine_online_seconds


async def record_heartbeat(
    db: AsyncSession, beat: Heartbeat, *, peer_ip: str | None, settings: Settings, hub: Hub | None
) -> HeartbeatAck:
    row = await _row(db)
    was_online = row.online_state
    now = clock.now()
    row.last_heartbeat_at = now
    row.peer_ip = peer_ip
    row.engine_version = beat.engine_version
    row.applied_config_version = beat.applied_config_version
    row.applied_blocklist_versions = beat.applied_blocklist_versions.model_dump()
    row.uptime_seconds = beat.uptime_seconds
    row.components = beat.components.model_dump()
    row.counters = dict(beat.counters)
    row.last_errors = list(beat.last_errors)
    row.host_drift = [d.model_dump() for d in beat.host_drift]
    row.host_trial = beat.host_trial.model_dump(mode="json") if beat.host_trial else None
    trial_id = beat.host_trial.id if beat.host_trial else None
    if row.host_trial_confirm != trial_id:
        row.host_trial_confirm = None  # that trial ended (kept, undone or replaced)
    confirm = row.host_trial_confirm
    if not was_online:
        row.online_state, row.state_changed_at = True, now
        audit_service.record(
            db,
            action="engine.online",
            result=AuditResult.SUCCESS,
            actor=None,
            ctx=RequestContext(ip=peer_ip, user_agent="sentinel-engine"),
            details={"engine_version": beat.engine_version},
        )
    desired = await desired_state(db)
    await db.commit()
    if hub is not None:
        hub.publish("engine.status", (await build_status(db, settings)).model_dump(mode="json"))
    return HeartbeatAck(received_at=now, desired=desired, confirm_host_trial=confirm)


async def compute_drift(db: AsyncSession, row: EngineStatus, desired: DesiredState) -> list[DriftItem]:
    drift: list[DriftItem] = []
    if row.applied_config_version != desired.config_version:
        drift.append(
            DriftItem(
                field="config_version",
                desired=desired.config_version,
                actual=row.applied_config_version,
                message="engine has not applied the latest configuration",
            )
        )
    applied = row.applied_blocklist_versions or {}
    for target in ("dns", "proxy"):
        want = getattr(desired.blocklist_versions, target)
        if applied.get(target) != want:
            drift.append(
                DriftItem(
                    field=f"blocklist_version.{target}",
                    desired=want,
                    actual=applied.get(target),
                    message=f"engine has not applied the latest {target} blocklist",
                )
            )
    comps: dict[str, Any] = row.components or {}
    system = await get_settings(db, "system", SystemSettings)
    dns = await get_settings(db, "dns", DnsSettings)
    proxy = await get_settings(db, "proxy", ProxySettings)
    expectations = [
        ("system_dns_applied", system.set_system_dns_on_start, "system DNS"),
        ("system_proxy_applied", system.set_system_proxy_on_start, "system proxy"),
        ("dns_listening", dns.enabled, "DNS server"),
        ("proxy_listening", proxy.enabled, "proxy server"),
    ]
    for key, want_on, label in expectations:
        actual = bool(comps.get(key, False))
        if actual != want_on:
            state = "should be" if want_on else "should not be"
            drift.append(
                DriftItem(field=key, desired=want_on, actual=actual, message=f"{label} {state} active")
            )
    if system.kill_switch_mode is not KillSwitchMode.OFF and not comps.get("kill_switch_active"):
        drift.append(
            DriftItem(
                field="kill_switch_active",
                desired=True,
                actual=False,
                message=f"kill switch '{system.kill_switch_mode.value}' is not in place",
            )
        )
    for item in row.host_drift or []:
        drift.append(
            DriftItem(
                field=f"host.{item.get('field', '?')}",
                desired=item.get("desired"),
                actual=item.get("actual"),
                message=str(item.get("message", "")),
            )
        )
    if system.kill_switch_mode is KillSwitchMode.OFF and comps.get("kill_switch_active"):
        drift.append(
            DriftItem(
                field="kill_switch_active",
                desired=False,
                actual=True,
                message="kill switch is active although kill_switch_mode is 'off'",
            )
        )
    return drift


def trial_out(row: EngineStatus | None, online: bool) -> HostTrialOut | None:
    t = row.host_trial if row is not None else None
    if not t or not online:
        return None
    deadline = datetime.fromisoformat(str(t["deadline"]))
    return HostTrialOut(
        id=str(t["id"]),
        deadline=deadline,
        seconds_left=max(0, math.ceil((deadline - clock.now()).total_seconds())),
        parts=list(t.get("parts") or []),
        confirm_requested=row is not None and row.host_trial_confirm == t["id"],
    )


async def confirm_trial(
    db: AsyncSession,
    trial_id: str,
    *,
    actor: User,
    ctx: RequestContext,
    settings: Settings,
    hub: Hub | None,
) -> EngineStatusOut:
    """Keep the host changes of a pending trial; the engine gets it with its next heartbeat ack."""
    row = await db.get(EngineStatus, 1, populate_existing=True)
    trial = trial_out(row, is_online(row, settings))
    if row is None or trial is None or trial.id != trial_id:
        raise AppError(409, "no_pending_trial", "There are no host changes waiting for confirmation")
    if trial.seconds_left <= 0:
        raise AppError(409, "trial_expired", "Too late: the engine is undoing these changes")
    row.host_trial_confirm = trial_id
    audit_service.record(
        db,
        action="engine.host_trial.confirm",
        result=AuditResult.SUCCESS,
        actor=actor,
        ctx=ctx,
        target_type="engine",
        target_id=trial_id,
        details={"parts": trial.parts, "seconds_left": trial.seconds_left},
    )
    await db.commit()
    status = await build_status(db, settings)
    if hub is not None:
        hub.publish("engine.status", status.model_dump(mode="json"))
    return status


async def build_status(db: AsyncSession, settings: Settings) -> EngineStatusOut:
    row = await db.get(EngineStatus, 1, populate_existing=True)
    desired = await desired_state(db)
    online = is_online(row, settings)
    if row is None or row.last_heartbeat_at is None:
        return EngineStatusOut(
            online=False,
            last_heartbeat_at=None,
            seconds_since_heartbeat=None,
            engine_version=None,
            uptime_seconds=None,
            components={},
            counters={},
            last_errors=[],
            applied_config_version=None,
            applied_blocklist_versions={},
            desired=desired,
            drift=[
                DriftItem(
                    field="engine", desired="online", actual="never seen", message="no heartbeat received yet"
                )
            ],
        )
    drift = await compute_drift(db, row, desired)
    if not online:
        drift.insert(
            0,
            DriftItem(
                field="engine",
                desired="online",
                actual="offline",
                message=f"no heartbeat for over {settings.engine_online_seconds}s",
            ),
        )
    return EngineStatusOut(
        online=online,
        last_heartbeat_at=row.last_heartbeat_at,
        seconds_since_heartbeat=round((clock.now() - row.last_heartbeat_at).total_seconds(), 1),
        engine_version=row.engine_version,
        uptime_seconds=row.uptime_seconds,
        components=row.components or {},
        counters=row.counters or {},
        last_errors=row.last_errors or [],
        applied_config_version=row.applied_config_version,
        applied_blocklist_versions=row.applied_blocklist_versions or {},
        desired=desired,
        drift=drift,
        host_trial=trial_out(row, online),
    )


async def check_offline(db: AsyncSession, settings: Settings, hub: Hub | None) -> bool:
    """Detect an online -> offline transition (audit + publish once). Returns True if one happened."""
    row = await db.get(EngineStatus, 1, populate_existing=True)
    if row is None or not row.online_state or is_online(row, settings):
        return False
    row.online_state, row.state_changed_at = False, clock.now()
    audit_service.record(
        db,
        action="engine.offline",
        result=AuditResult.FAILURE,
        actor=None,
        ctx=None,
        details={"last_heartbeat_at": row.last_heartbeat_at.isoformat() if row.last_heartbeat_at else None},
    )
    await db.commit()
    if hub is not None:
        hub.publish("engine.status", (await build_status(db, settings)).model_dump(mode="json"))
    return True
