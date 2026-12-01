"""Policy profiles (built-ins kids/guest/work + custom) and device assignments."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import DeviceAssignment, PolicyProfile
from sentinel_api.models.user import User
from sentinel_api.schemas.config import AssignmentCreate, AssignmentUpdate, ProfileCreate, ProfileUpdate
from sentinel_api.services.config_service import diff, record_change
from sentinel_api.services.context import RequestContext

BUILTIN_PROFILES = ("kids", "guest", "work")
_PROFILE_FIELDS = (
    "name",
    "description",
    "safe_search",
    "block_trackers",
    "block_suspicious_tlds",
    "blocked_categories",
    "blocked_domains",
    "schedule",
    "timezone",
    "out_of_schedule_action",
)
_ASSIGNMENT_FIELDS = ("mac", "ip", "label", "profile_id", "privacy_shield")


def _profile_values(data: ProfileCreate | ProfileUpdate, *, partial: bool) -> dict[str, Any]:
    values = data.model_dump(mode="json", exclude_unset=partial)
    return {k: v for k, v in values.items() if not (partial and v is None)}


def _state(obj: object, fields: tuple[str, ...]) -> dict[str, Any]:
    return {f: getattr(obj, f) for f in fields}


async def _flush(db: AsyncSession, code: str, message: str) -> None:
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(409, code, message) from exc


# ------------------------------------------------------------------ profiles


async def list_profiles(db: AsyncSession) -> list[PolicyProfile]:
    return list(
        (
            await db.scalars(select(PolicyProfile).order_by(PolicyProfile.builtin.desc(), PolicyProfile.id))
        ).all()
    )


async def get_profile(db: AsyncSession, profile_id: int) -> PolicyProfile:
    profile = await db.get(PolicyProfile, profile_id)
    if profile is None:
        raise AppError(404, "not_found", "Profile not found")
    return profile


async def create_profile(
    db: AsyncSession, data: ProfileCreate, *, actor: User, ctx: RequestContext
) -> PolicyProfile:
    now = clock.now()
    profile = PolicyProfile(
        **_profile_values(data, partial=False), builtin=False, created_at=now, updated_at=now
    )
    db.add(profile)
    await _flush(db, "profile_exists", "A profile with this name exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.policy.profile.create",
        target_type="policy_profile",
        target_id=profile.id,
        details={"name": profile.name},
    )
    await db.commit()
    return profile


async def update_profile(
    db: AsyncSession, profile_id: int, data: ProfileUpdate, *, actor: User, ctx: RequestContext
) -> PolicyProfile:
    profile = await get_profile(db, profile_id)
    values = _profile_values(data, partial=True)
    if profile.builtin and "name" in values and values["name"].lower() != profile.name.lower():
        raise AppError(409, "builtin", "Built-in profiles cannot be renamed")
    before = _state(profile, _PROFILE_FIELDS)
    for key, value in values.items():
        setattr(profile, key, value)
    changes = diff(before, _state(profile, _PROFILE_FIELDS))
    if not changes:
        return profile
    profile.updated_at = clock.now()
    await _flush(db, "profile_exists", "A profile with this name exists")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.policy.profile.update",
        target_type="policy_profile",
        target_id=profile.id,
        details={"changes": changes},
    )
    await db.commit()
    return profile


async def delete_profile(db: AsyncSession, profile_id: int, *, actor: User, ctx: RequestContext) -> None:
    profile = await get_profile(db, profile_id)
    if profile.builtin:
        raise AppError(409, "builtin", "Built-in profiles cannot be deleted")
    in_use = await db.scalar(
        select(func.count(DeviceAssignment.id)).where(DeviceAssignment.profile_id == profile_id)
    )
    if in_use:
        raise AppError(
            409, "profile_in_use", f"Profile is assigned to {in_use} device(s); reassign them first"
        )
    name = profile.name
    await db.delete(profile)
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.policy.profile.delete",
        target_type="policy_profile",
        target_id=profile_id,
        details={"name": name},
    )
    await db.commit()


# ------------------------------------------------------------------ device assignments


async def list_assignments(db: AsyncSession) -> list[DeviceAssignment]:
    return list((await db.scalars(select(DeviceAssignment).order_by(DeviceAssignment.id))).all())


async def _get_assignment(db: AsyncSession, assignment_id: int) -> DeviceAssignment:
    a = await db.get(DeviceAssignment, assignment_id)
    if a is None:
        raise AppError(404, "not_found", "Device assignment not found")
    return a


async def create_assignment(
    db: AsyncSession, data: AssignmentCreate, *, actor: User, ctx: RequestContext
) -> DeviceAssignment:
    await get_profile(db, data.profile_id)
    now = clock.now()
    assignment = DeviceAssignment(**data.model_dump(), created_at=now, updated_at=now)
    db.add(assignment)
    await _flush(db, "device_exists", "This MAC or IP is already assigned")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.policy.assignment.create",
        target_type="device_assignment",
        target_id=assignment.id,
        details=data.model_dump(mode="json"),
    )
    await db.commit()
    return assignment


async def update_assignment(
    db: AsyncSession, assignment_id: int, data: AssignmentUpdate, *, actor: User, ctx: RequestContext
) -> DeviceAssignment:
    assignment = await _get_assignment(db, assignment_id)
    values = data.model_dump(exclude_unset=True)
    if values.get("profile_id") is not None:
        await get_profile(db, values["profile_id"])
    before = _state(assignment, _ASSIGNMENT_FIELDS)
    for key, value in values.items():
        if key in ("label", "profile_id", "privacy_shield") and value is None:
            continue
        setattr(assignment, key, value)
    if assignment.mac is None and assignment.ip is None:
        await db.rollback()
        raise AppError(422, "validation_error", "a device needs a mac or an ip")
    changes = diff(before, _state(assignment, _ASSIGNMENT_FIELDS))
    if not changes:
        return assignment
    assignment.updated_at = clock.now()
    await _flush(db, "device_exists", "This MAC or IP is already assigned")
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.policy.assignment.update",
        target_type="device_assignment",
        target_id=assignment.id,
        details={"changes": changes},
    )
    await db.commit()
    return assignment


async def delete_assignment(
    db: AsyncSession, assignment_id: int, *, actor: User, ctx: RequestContext
) -> None:
    assignment = await _get_assignment(db, assignment_id)
    details = {"mac": assignment.mac, "ip": assignment.ip, "profile_id": assignment.profile_id}
    await db.delete(assignment)
    await record_change(
        db,
        actor=actor,
        ctx=ctx,
        action="config.policy.assignment.delete",
        target_type="device_assignment",
        target_id=assignment_id,
        details=details,
    )
    await db.commit()
