"""Events reported by the engine (append-only) + hourly rollups + engine status.

Every event carries an engine-generated UUID (unique) so retried batches are idempotent.
`ts` is the engine's event time (UTC); `received_at` is when the API stored it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, Float, Index, Integer, PrimaryKeyConstraint, String
from sqlalchemy.orm import Mapped, mapped_column

from sentinel_api.core.clock import clock
from sentinel_api.db.base import Base, UTCDateTime


class DnsQuery(Base):
    __tablename__ = "dns_queries"
    __table_args__ = (
        Index("ix_dns_queries_ts", "ts"),
        # (action, ts) + qname/reason so top-blocked and block-reason queries are index-only
        Index("ix_dns_queries_action_ts", "action", "ts", "qname", "reason"),
        Index("ix_dns_queries_qname_ts", "qname", "ts"),
        Index("ix_dns_queries_client_ts", "client_ip", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_uuid: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    client_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    qname: Mapped[str] = mapped_column(String(253), nullable=False)
    qtype: Mapped[str] = mapped_column(String(10), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)  # allowed|blocked|rewritten|error
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rule: Mapped[str | None] = mapped_column(String(253), nullable=True)
    upstream: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rcode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    profile: Mapped[str | None] = mapped_column(String(32), nullable=True)


class ProxyRequest(Base):
    __tablename__ = "proxy_requests"
    __table_args__ = (
        Index("ix_proxy_requests_ts", "ts"),
        Index("ix_proxy_requests_action_ts", "action", "ts", "reason", "host"),
        Index("ix_proxy_requests_host_ts", "host", "ts"),
        Index("ix_proxy_requests_client_ts", "client_ip", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_uuid: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    client_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    client_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    host: Mapped[str] = mapped_column(String(253), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    path: Mapped[str | None] = mapped_column(String(2048), nullable=True)  # only when log_mode=full_url
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bytes_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    intercepted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)  # allowed|blocked|error
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)


class CertEvent(Base):
    """A leaf certificate the engine actually issued (cache hits are never reported; AUDIT #43)."""

    __tablename__ = "cert_events"
    __table_args__ = (Index("ix_cert_events_ts", "ts"), Index("ix_cert_events_host_ts", "host", "ts"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_uuid: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    host: Mapped[str] = mapped_column(String(253), nullable=False)
    serial: Mapped[str] = mapped_column(String(64), nullable=False)
    not_after: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class EngineLog(Base):
    __tablename__ = "engine_logs"
    __table_args__ = (Index("ix_engine_logs_ts", "ts"), Index("ix_engine_logs_level_ts", "level", "ts"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_uuid: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    level: Mapped[str] = mapped_column(String(8), nullable=False)
    component: Mapped[str] = mapped_column(String(32), nullable=False)
    message: Mapped[str] = mapped_column(String(2000), nullable=False)


class StatsHourly(Base):
    """Per-hour counters, maintained incrementally on ingest and reconciled by the scheduler."""

    __tablename__ = "stats_hourly"
    __table_args__ = (PrimaryKeyConstraint("bucket", "kind", "action", name="pk_stats_hourly"),)

    bucket: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)  # hour start, UTC
    kind: Mapped[str] = mapped_column(String(8), nullable=False)  # dns | proxy
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sum_latency: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class LatencyHourly(Base):
    """Per-hour histogram of DNS upstream latency (le_ms = bucket upper bound), maintained on ingest.

    Percentiles are interpolated from it, so /stats/overview never sorts raw rows (Step 4c perf)."""

    __tablename__ = "latency_hourly"
    __table_args__ = (PrimaryKeyConstraint("bucket", "le_ms", name="pk_latency_hourly"),)

    bucket: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    le_ms: Mapped[float] = mapped_column(Float, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class EngineStatus(Base):
    """Single row (id=1): the engine's last heartbeat."""

    __tablename__ = "engine_status"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    peer_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    engine_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    applied_config_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    applied_blocklist_versions: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False, default=dict)
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    components: Mapped[dict[str, bool]] = mapped_column(JSON, nullable=False, default=dict)
    counters: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    last_errors: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    # Where the host differs from the desired state, as last reported by the engine's reconciler.
    host_drift: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list, server_default="[]"
    )
    # Host changes waiting for confirmation (trial mode), as last reported; and the trial id the
    # dashboard confirmed (handed to the engine in the next heartbeat ack).
    host_trial: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    host_trial_confirm: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Last state the scheduler published (to detect online -> offline transitions).
    online_state: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    state_changed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
