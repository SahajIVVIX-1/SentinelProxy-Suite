"""Engine contract payloads (events, heartbeat, status) and log/stats responses."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, TypeAdapter

from sentinel_api.services.mac_service import InvalidMacError, normalize_mac

MAX_EVENTS_PER_BATCH = 5000


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("must be an IPv4 or IPv6 address") from exc


def _mac(value: str) -> str:
    try:
        return normalize_mac(value)
    except InvalidMacError as exc:
        raise ValueError(str(exc)) from exc


def _host(value: str) -> str:
    """Hosts/qnames as reported (DNS queries can be odd: '_dmarc', single labels): trim + lower only."""
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or any(c.isspace() for c in cleaned):
        raise ValueError("empty or contains whitespace")
    return cleaned


def _upper(value: str) -> str:
    return value.strip().upper()


IP = Annotated[str, Field(max_length=45), AfterValidator(_ip)]
MAC = Annotated[str, Field(max_length=32), AfterValidator(_mac)]
Host = Annotated[str, Field(min_length=1, max_length=253), AfterValidator(_host)]
Short = Annotated[str, Field(max_length=64)]


class _Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    uuid: uuid.UUID
    ts: AwareDatetime


class DnsAction(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    REWRITTEN = "rewritten"
    ERROR = "error"


class ProxyAction(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    ERROR = "error"


class DnsQueryEvent(_Event):
    type: Literal["dns_query"]
    client_ip: IP
    client_mac: MAC | None = None
    qname: Host
    qtype: Annotated[str, Field(min_length=1, max_length=10), AfterValidator(_upper)]
    action: DnsAction
    reason: Short | None = None
    rule: Annotated[str, Field(max_length=253)] | None = None
    upstream: Short | None = None
    rcode: Annotated[str, Field(max_length=16), AfterValidator(_upper)] | None = None
    latency_ms: float | None = Field(default=None, ge=0, le=600_000)
    profile: Annotated[str, Field(max_length=32)] | None = None


class ProxyRequestEvent(_Event):
    type: Literal["proxy_request"]
    client_ip: IP
    client_mac: MAC | None = None
    method: Annotated[str, Field(min_length=1, max_length=16), AfterValidator(_upper)]
    host: Host
    port: int = Field(ge=1, le=65535)
    path: Annotated[str, Field(max_length=2048)] | None = None  # dropped unless proxy log_mode=full_url
    status: int | None = Field(default=None, ge=0, le=999)
    bytes_in: int = Field(default=0, ge=0)
    bytes_out: int = Field(default=0, ge=0)
    intercepted: bool = False
    action: ProxyAction
    reason: Short | None = None
    latency_ms: float | None = Field(default=None, ge=0, le=600_000)


class CertIssuedEvent(_Event):
    type: Literal["cert_issued"]
    host: Host
    serial: Annotated[str, Field(min_length=1, max_length=64)]
    not_after: AwareDatetime
    # Only real issuances are reported; cache hits produce no rows (AUDIT #43).
    cache_hit: Literal[False] = False


class EngineLogEvent(_Event):
    type: Literal["engine_log"]
    level: Literal["warn", "error"]
    component: Annotated[str, Field(min_length=1, max_length=32)]
    message: Annotated[str, Field(min_length=1, max_length=2000)]


EngineEvent = Annotated[
    DnsQueryEvent | ProxyRequestEvent | CertIssuedEvent | EngineLogEvent, Field(discriminator="type")
]
event_adapter: TypeAdapter[EngineEvent] = TypeAdapter(EngineEvent)


class EventBatch(BaseModel):
    """Request body of POST /engine/events (documentation model; items are validated one by one)."""

    events: list[EngineEvent] = Field(max_length=MAX_EVENTS_PER_BATCH)


class RejectedEvent(BaseModel):
    index: int
    uuid: str | None
    errors: list[dict[str, Any]]


class IngestResult(BaseModel):
    accepted: int
    duplicate: int
    rejected: int
    errors: list[RejectedEvent] = Field(
        default_factory=list, description="Per-item validation errors (max 100)"
    )


# ------------------------------------------------------------------ heartbeat / status


class EngineComponents(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dns_listening: bool = False
    proxy_listening: bool = False
    system_dns_applied: bool = False
    system_proxy_applied: bool = False
    kill_switch_active: bool = False


class BlocklistVersions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dns: int = Field(default=0, ge=0)
    proxy: int = Field(default=0, ge=0)


class HostDrift(BaseModel):
    """One difference between this computer and the desired state (system DNS, proxy, kill switch)."""

    model_config = ConfigDict(extra="forbid")

    field: Annotated[str, Field(min_length=1, max_length=64)]
    desired: Annotated[str, Field(max_length=200)] | None = None
    actual: Annotated[str, Field(max_length=200)] | None = None
    message: Annotated[str, Field(min_length=1, max_length=300)]


TrialPart = Literal["dns", "proxy", "killSwitch"]


class HostTrial(BaseModel):
    """Host changes the engine applied on trial: undone at `deadline` unless confirmed."""

    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(min_length=1, max_length=64)]
    deadline: AwareDatetime
    parts: list[TrialPart] = Field(min_length=1, max_length=3)


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine_version: Annotated[str, Field(max_length=32)]
    applied_config_version: int = Field(ge=0)
    applied_blocklist_versions: BlocklistVersions = Field(default_factory=BlocklistVersions)
    uptime_seconds: int = Field(ge=0)
    components: EngineComponents = Field(default_factory=EngineComponents)
    counters: dict[Annotated[str, Field(max_length=64)], int | float] = Field(
        default_factory=dict, max_length=100
    )
    last_errors: list[Annotated[str, Field(max_length=500)]] = Field(default_factory=list, max_length=20)
    host_drift: list[HostDrift] = Field(default_factory=list, max_length=20)
    host_trial: HostTrial | None = None


class DesiredState(BaseModel):
    config_version: int
    blocklist_versions: BlocklistVersions


class HeartbeatAck(BaseModel):
    received_at: datetime
    desired: DesiredState
    confirm_host_trial: str | None = Field(
        default=None, description="Keep the host changes of this trial (confirmed in the dashboard)"
    )


class HostTrialOut(BaseModel):
    id: str
    deadline: datetime
    seconds_left: int
    parts: list[TrialPart]
    confirm_requested: bool


class HostTrialConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(min_length=1, max_length=64)]


class DriftItem(BaseModel):
    field: str
    desired: Any
    actual: Any
    message: str


class EngineStatusOut(BaseModel):
    online: bool
    last_heartbeat_at: datetime | None
    seconds_since_heartbeat: float | None
    engine_version: str | None
    uptime_seconds: int | None
    components: dict[str, bool]
    counters: dict[str, Any]
    last_errors: list[str]
    applied_config_version: int | None
    applied_blocklist_versions: dict[str, int]
    desired: DesiredState
    drift: list[DriftItem]
    host_trial: HostTrialOut | None = None


# ------------------------------------------------------------------ logs


class LogPage[T](BaseModel):
    items: list[T]
    next_cursor: str | None = Field(description="Pass as ?cursor= to get the next (older) page")
    limit: int


class DnsQueryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uuid: str
    ts: datetime
    client_ip: str
    client_mac: str | None
    qname: str
    qtype: str
    action: str
    reason: str | None
    rule: str | None
    upstream: str | None
    rcode: str | None
    latency_ms: float | None
    profile: str | None


class ProxyRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uuid: str
    ts: datetime
    client_ip: str
    client_mac: str | None
    method: str
    host: str
    port: int
    path: str | None
    status: int | None
    bytes_in: int
    bytes_out: int
    intercepted: bool
    action: str
    reason: str | None
    latency_ms: float | None


class CertEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uuid: str
    ts: datetime
    host: str
    serial: str
    not_after: datetime


class EngineLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_uuid: str
    ts: datetime
    level: str
    component: str
    message: str


# ------------------------------------------------------------------ stats


class SeriesPoint(BaseModel):
    bucket: datetime
    dns_total: int
    dns_blocked: int
    dns_rewritten: int = 0
    proxy_total: int
    proxy_blocked: int


class CountItem(BaseModel):
    key: str
    count: int


class StatsOverview(BaseModel):
    range: str
    from_: datetime = Field(alias="from")
    to: datetime
    bucket_seconds: int
    dns_total: int
    dns_blocked: int
    dns_blocked_pct: float
    proxy_total: int
    proxy_blocked: int
    proxy_blocked_pct: float
    dns_rewritten: int = 0
    active_clients: int = Field(0, description="Distinct DNS client IPs in the range")
    series: list[SeriesPoint]
    top_domains: list[CountItem]
    top_blocked_domains: list[CountItem]
    top_clients: list[CountItem]
    block_reasons: list[CountItem]
    upstream_latency_ms: dict[str, float | None] = Field(description="p50 / p95 of DNS upstream latency")

    model_config = ConfigDict(populate_by_name=True)


class ClientStat(BaseModel):
    client_ip: str
    client_mac: str | None = Field(description="Most recently seen MAC for this IP")
    label: str | None = Field(description="Device assignment label (matched by IP, then MAC)")
    profile_id: int | None
    queries: int
    blocked: int
    blocked_pct: float
    last_seen: datetime


class ClientList(BaseModel):
    range: str
    items: list[ClientStat]
    total: int = Field(description="Distinct clients in the range (items is capped at `limit`)")
    limit: int


# ------------------------------------------------------------------ self-audit


class CheckStatus(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"


class AuditCheck(BaseModel):
    id: str
    status: CheckStatus
    message: str
    fix: str | None = None


class SelfAuditReport(BaseModel):
    generated_at: datetime
    summary: dict[str, Any]
    checks: list[AuditCheck]
