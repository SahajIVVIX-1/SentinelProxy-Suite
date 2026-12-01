"""Configuration domains (the API is the single source of truth; the engine pulls these).

Singleton settings documents (dns, safesearch, proxy, adaptive, system) live in `settings` as
pydantic-validated JSON. Collections with identity are real tables.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from sentinel_api.core.clock import clock
from sentinel_api.db.base import Base, UTCDateTime


def _enum(cls: type[enum.Enum], name: str) -> Enum:
    return Enum(
        cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=16,
        values_callable=lambda e: [m.value for m in e],
    )


class AppliesTo(enum.StrEnum):
    DNS = "dns"
    PROXY = "proxy"
    BOTH = "both"


class UpstreamProtocol(enum.StrEnum):
    UDP = "udp"
    DOH = "doh"  # reserved: validated but not yet served by the engine
    DOT = "dot"  # reserved


class ScheduleAction(enum.StrEnum):
    ALLOW = "allow"
    BLOCK = "block"


class JobStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class SuggestionStatus(enum.StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    DISMISSED = "dismissed"


class ConfigMeta(Base):
    """Single row (id=1) holding the global, monotonic configuration version."""

    __tablename__ = "config_meta"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    # Bumped whenever the effective DNS / proxy blocklist export changes (Step 4c).
    blocklist_version_dns: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    blocklist_version_proxy: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )


class SettingsDocument(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(32), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    updated_by_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class DnsUpstream(Base):
    __tablename__ = "dns_upstreams"
    __table_args__ = (UniqueConstraint("address", "port", "protocol", name="uq_dns_upstreams_endpoint"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    address: Mapped[str] = mapped_column(String(45), nullable=False)  # canonical IPv4/IPv6 text
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=53)
    protocol: Mapped[UpstreamProtocol] = mapped_column(
        _enum(UpstreamProtocol, "upstream_protocol"), nullable=False
    )
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)  # lower = tried first
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    selected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)


class SafeSearchRewrite(Base):
    __tablename__ = "safesearch_rewrites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String(253), nullable=False, unique=True)  # exact host match
    target: Mapped[str] = mapped_column(String(253), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    comment: Mapped[str] = mapped_column(String(200), nullable=False, default="")


class PolicyProfile(Base):
    __tablename__ = "policy_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32, collation="NOCASE"), nullable=False, unique=True)
    builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    description: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    safe_search: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    block_trackers: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    block_suspicious_tlds: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    blocked_categories: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    blocked_domains: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    # {"mon": [{"start": "08:00", "end": "20:00"}], ...}; empty/missing = no schedule (always allowed)
    schedule: Mapped[dict[str, list[dict[str, str]]]] = mapped_column(JSON, nullable=False, default=dict)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="Asia/Kolkata")
    out_of_schedule_action: Mapped[ScheduleAction] = mapped_column(
        _enum(ScheduleAction, "schedule_action"), nullable=False, default=ScheduleAction.BLOCK
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)


class DeviceAssignment(Base):
    __tablename__ = "device_assignments"
    __table_args__ = (CheckConstraint("mac IS NOT NULL OR ip IS NOT NULL", name="device_identified"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True, unique=True)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True, unique=True)
    label: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    profile_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("policy_profiles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    privacy_shield: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # AUDIT 7.7
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)


class BlocklistSource(Base):
    __tablename__ = "blocklist_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64, collation="NOCASE"), nullable=False, unique=True)
    url: Mapped[str | None] = mapped_column(String(2048), nullable=True)  # None = file-imported source
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    applies_to: Mapped[AppliesTo] = mapped_column(_enum(AppliesTo, "applies_to"), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    refresh_interval_hours: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)


class BlocklistEntry(Base):
    """Blocks `domain` and all of its subdomains."""

    __tablename__ = "blocklist_entries"
    __table_args__ = (
        Index(
            "uq_blocklist_entries_source_domain",
            "source_id",
            "domain",
            unique=True,
            sqlite_where=text("source_id IS NOT NULL"),
        ),
        Index(
            "uq_blocklist_entries_custom_domain",
            "domain",
            "applies_to",
            unique=True,
            sqlite_where=text("source_id IS NULL"),
        ),
        Index("ix_blocklist_entries_domain", "domain"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    applies_to: Mapped[AppliesTo] = mapped_column(_enum(AppliesTo, "applies_to"), nullable=False)
    source_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("blocklist_sources.id", ondelete="CASCADE"), nullable=True
    )
    comment: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    last_job_id: Mapped[str | None] = mapped_column(String(32), nullable=True)


def _job_id() -> str:
    return uuid.uuid4().hex


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        # At most one queued/running job per blocklist source (AUDIT #46).
        Index(
            "uq_jobs_active_source",
            "source_id",
            unique=True,
            sqlite_where=text("status IN ('queued', 'running') AND source_id IS NOT NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_job_id)
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[JobStatus] = mapped_column(_enum(JobStatus, "job_status"), nullable=False, index=True)
    source_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("blocklist_sources.id", ondelete="CASCADE"), nullable=True
    )
    progress: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)  # 0..1
    counts: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class AdaptiveSuggestion(Base):
    __tablename__ = "adaptive_suggestions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), nullable=False, unique=True)
    reasons: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    status: Mapped[SuggestionStatus] = mapped_column(
        _enum(SuggestionStatus, "suggestion_status"),
        nullable=False,
        default=SuggestionStatus.PENDING,
        index=True,
    )
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    decided_by_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
