"""Pydantic models for every configuration domain (input validation + responses + snapshot)."""

from __future__ import annotations

import ipaddress
import itertools
import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    AfterValidator,
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from sentinel_api.core.domains import InvalidDomainError, ListFormat, normalize_domain
from sentinel_api.core.heuristics import normalize_tld
from sentinel_api.core.ports import ports
from sentinel_api.models.config import (
    AppliesTo,
    JobStatus,
    ScheduleAction,
    SuggestionStatus,
    UpstreamProtocol,
)
from sentinel_api.services.mac_service import InvalidMacError, normalize_mac


class Strict(BaseModel):
    """Unknown fields are rejected (typos must not be silently ignored)."""

    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ------------------------------------------------------------------ reusable validated types


def _domain(value: str) -> str:
    try:
        return normalize_domain(value)
    except InvalidDomainError as exc:
        raise ValueError(str(exc)) from exc


def _domain_list(values: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for v in values:
        seen[_domain(v)] = None
    return list(seen)


def _ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("must be a valid IPv4 or IPv6 address") from exc
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError("unspecified/multicast addresses are not allowed")
    return str(ip)


def _mac(value: str) -> str:
    try:
        return normalize_mac(value)
    except InvalidMacError as exc:
        raise ValueError(str(exc)) from exc


Domain = Annotated[str, Field(max_length=253), AfterValidator(_domain)]
DomainList = Annotated[list[str], Field(max_length=1000), AfterValidator(_domain_list)]
IPAddressStr = Annotated[str, Field(max_length=45), AfterValidator(_ip)]
MacStr = Annotated[str, Field(max_length=32), AfterValidator(_mac)]
Port = Annotated[int, Field(ge=1, le=65535)]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")]
Keyword = Annotated[str, Field(pattern=r"^[a-z0-9]{2,32}$")]
NameStr = Annotated[str, Field(min_length=1, max_length=64)]


# ------------------------------------------------------------------ DNS


class BlockResponse(StrEnum):
    NXDOMAIN = "nxdomain"  # name does not exist
    NULL_IP = "null_ip"  # 0.0.0.0 / ::
    # The SentinelProxy server IP, so browsers show the block page. Browsers only connect to 80/443,
    # so this needs gateway.use_standard_ports (validated across sections in config_service).
    BLOCK_PAGE = "block_page"


class DnsSettings(Strict):
    """Load-balancing ('smart'/'random') from v1 is intentionally gone (it was dead code; AUDIT #40):
    upstreams are tried in failover order by `priority`."""

    enabled: bool = True
    listen_port: Port = 53
    block_response: BlockResponse = BlockResponse.NULL_IP
    cache_enabled: bool = True
    cache_max_entries: int = Field(default=10_000, ge=0, le=1_000_000)
    cache_min_ttl_seconds: int = Field(default=0, ge=0, le=86_400)
    cache_max_ttl_seconds: int = Field(default=86_400, ge=0, le=7 * 86_400)
    query_logging: bool = True

    @model_validator(mode="after")
    def _ttl_order(self) -> Self:
        if self.cache_min_ttl_seconds > self.cache_max_ttl_seconds:
            raise ValueError("cache_min_ttl_seconds must be <= cache_max_ttl_seconds")
        return self


class DnsSettingsPatch(Strict):
    enabled: bool | None = None
    listen_port: Port | None = None
    block_response: BlockResponse | None = None
    cache_enabled: bool | None = None
    cache_max_entries: int | None = Field(default=None, ge=0, le=1_000_000)
    cache_min_ttl_seconds: int | None = Field(default=None, ge=0, le=86_400)
    cache_max_ttl_seconds: int | None = Field(default=None, ge=0, le=7 * 86_400)
    query_logging: bool | None = None


def _supported_protocol(value: UpstreamProtocol) -> UpstreamProtocol:
    if value is not UpstreamProtocol.UDP:
        raise ValueError(
            f"protocol '{value.value}' is reserved for a later release; only 'udp' is supported now"
        )
    return value


SupportedProtocol = Annotated[UpstreamProtocol, AfterValidator(_supported_protocol)]


class UpstreamCreate(Strict):
    name: NameStr
    address: IPAddressStr
    port: Port = 53
    protocol: SupportedProtocol = UpstreamProtocol.UDP
    priority: int = Field(default=100, ge=0, le=10_000)
    enabled: bool = True
    selected: bool = True


class UpstreamUpdate(Strict):
    name: NameStr | None = None
    address: IPAddressStr | None = None
    port: Port | None = None
    protocol: SupportedProtocol | None = None
    priority: int | None = Field(default=None, ge=0, le=10_000)
    enabled: bool | None = None
    selected: bool | None = None


class UpstreamOut(Out):
    id: int
    name: str
    address: str
    port: int
    protocol: UpstreamProtocol
    priority: int
    enabled: bool
    selected: bool


# ------------------------------------------------------------------ SafeSearch


class SafeSearchSettings(Strict):
    enabled: bool = True


class SafeSearchSettingsPatch(Strict):
    enabled: bool | None = None


class RewriteCreate(Strict):
    host: Domain
    target: Domain
    enabled: bool = True
    comment: str = Field(default="", max_length=200)


class RewriteUpdate(Strict):
    target: Domain | None = None
    enabled: bool | None = None
    comment: str | None = Field(default=None, max_length=200)


class RewriteOut(Out):
    id: int
    host: str
    target: str
    enabled: bool
    builtin: bool
    comment: str


class SafeSearchOut(BaseModel):
    enabled: bool
    rewrites: list[RewriteOut]


# ------------------------------------------------------------------ Proxy


class ProxyLogMode(StrEnum):
    HOST_ONLY = "host_only"  # default: never store paths/query strings (AUDIT #26)
    FULL_URL = "full_url"


def _ports(values: list[int]) -> list[int]:
    unique = sorted(set(values))
    if not unique:
        raise ValueError("at least one CONNECT port is required")
    return unique


ConnectPorts = Annotated[list[Port], Field(max_length=64), AfterValidator(_ports)]


class ProxySettings(Strict):
    enabled: bool = True
    port: Port = Field(default_factory=lambda: ports().proxy)
    # Off for new installs (Step 6a): decrypting HTTPS is opt-in and needs the CA on every client.
    tls_interception: bool = False
    no_intercept_hosts: DomainList = Field(
        default_factory=list
    )  # tunnelled without MITM (banking, pinned apps)
    allowed_connect_ports: ConnectPorts = Field(default_factory=lambda: [80, 443, 8443])  # AUDIT #25
    block_private_destinations: bool = True  # refuse CONNECT/HTTP to loopback/private/link-local (AUDIT #25)
    log_mode: ProxyLogMode = ProxyLogMode.HOST_ONLY
    safesearch_enabled: bool = True


class ProxySettingsPatch(Strict):
    enabled: bool | None = None
    port: Port | None = None
    tls_interception: bool | None = None
    no_intercept_hosts: DomainList | None = None
    allowed_connect_ports: ConnectPorts | None = None
    block_private_destinations: bool | None = None
    log_mode: ProxyLogMode | None = None
    safesearch_enabled: bool | None = None


# ------------------------------------------------------------------ Policies

WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$|^24:00$")


def _minutes(value: str) -> int:
    hours, minutes = value.split(":")
    return int(hours) * 60 + int(minutes)


class TimeWindow(Strict):
    """An allowed window within one day. end may be 24:00 (end of day). Midnight-crossing windows
    are expressed as two windows on consecutive days."""

    start: str
    end: str

    @field_validator("start", "end")
    @classmethod
    def _format(cls, value: str) -> str:
        if not _HHMM.fullmatch(value):
            raise ValueError("time must be HH:MM (00:00-23:59, or 24:00 for end of day)")
        return value

    @model_validator(mode="after")
    def _order(self) -> Self:
        if self.start == "24:00":
            raise ValueError("start cannot be 24:00")
        if _minutes(self.end) <= _minutes(self.start):
            raise ValueError("end must be after start")
        return self


def _schedule(value: dict[str, list[TimeWindow]]) -> dict[str, list[TimeWindow]]:
    out: dict[str, list[TimeWindow]] = {}
    for day, windows in value.items():
        if day not in WEEKDAYS:
            raise ValueError(f"unknown weekday {day!r}; use {', '.join(WEEKDAYS)}")
        ordered = sorted(windows, key=lambda w: _minutes(w.start))
        for prev, cur in itertools.pairwise(ordered):
            if _minutes(cur.start) < _minutes(prev.end):
                raise ValueError(f"{day}: windows {prev.start}-{prev.end} and {cur.start}-{cur.end} overlap")
        if ordered:
            out[day] = ordered
    return out


WeeklySchedule = Annotated[dict[str, list[TimeWindow]], AfterValidator(_schedule)]


def _timezone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"unknown IANA timezone {value!r}") from exc
    return value


TimezoneStr = Annotated[str, Field(max_length=64), AfterValidator(_timezone)]
ProfileName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}$")]


class ProfileCreate(Strict):
    name: ProfileName
    description: str = Field(default="", max_length=200)
    safe_search: bool = False
    block_trackers: bool = False
    block_suspicious_tlds: bool = False
    blocked_categories: list[Slug] = Field(default_factory=list, max_length=50)
    blocked_domains: DomainList = Field(default_factory=list)
    schedule: WeeklySchedule = Field(default_factory=dict)  # empty = no schedule (always allowed)
    timezone: TimezoneStr = "Asia/Kolkata"
    out_of_schedule_action: ScheduleAction = ScheduleAction.BLOCK


class ProfileUpdate(Strict):
    name: ProfileName | None = None
    description: str | None = Field(default=None, max_length=200)
    safe_search: bool | None = None
    block_trackers: bool | None = None
    block_suspicious_tlds: bool | None = None
    blocked_categories: list[Slug] | None = Field(default=None, max_length=50)
    blocked_domains: DomainList | None = None
    schedule: WeeklySchedule | None = None
    timezone: TimezoneStr | None = None
    out_of_schedule_action: ScheduleAction | None = None


class ProfileOut(Out):
    id: int
    name: str
    builtin: bool
    description: str
    safe_search: bool
    block_trackers: bool
    block_suspicious_tlds: bool
    blocked_categories: list[str]
    blocked_domains: list[str]
    schedule: dict[str, list[TimeWindow]]
    timezone: str
    out_of_schedule_action: ScheduleAction


class AssignmentCreate(Strict):
    mac: MacStr | None = None
    ip: IPAddressStr | None = None
    label: str = Field(default="", max_length=64)
    profile_id: int = Field(ge=1)
    privacy_shield: bool = False

    @model_validator(mode="after")
    def _identified(self) -> Self:
        if self.mac is None and self.ip is None:
            raise ValueError("a device needs a mac or an ip")
        return self


class AssignmentUpdate(Strict):
    mac: MacStr | None = None
    ip: IPAddressStr | None = None
    label: str | None = Field(default=None, max_length=64)
    profile_id: int | None = Field(default=None, ge=1)
    privacy_shield: bool | None = None


class AssignmentOut(Out):
    id: int
    mac: str | None
    ip: str | None
    label: str
    profile_id: int
    privacy_shield: bool


# ------------------------------------------------------------------ Blocklists


class SourceCreate(Strict):
    name: NameStr
    url: AnyHttpUrl | None = None  # None = entries come from file imports
    format: ListFormat = ListFormat.DOMAINS
    applies_to: AppliesTo = AppliesTo.BOTH
    enabled: bool = True
    refresh_interval_hours: int | None = Field(default=None, ge=1, le=24 * 30)


class SourceUpdate(Strict):
    name: NameStr | None = None
    url: AnyHttpUrl | None = None
    format: ListFormat | None = None
    applies_to: AppliesTo | None = None
    enabled: bool | None = None
    refresh_interval_hours: int | None = Field(default=None, ge=1, le=24 * 30)


class SourceOut(Out):
    id: int
    name: str
    url: str | None
    format: ListFormat
    applies_to: AppliesTo
    enabled: bool
    refresh_interval_hours: int | None
    last_synced_at: datetime | None
    last_status: str | None
    last_error: str | None
    entry_count: int


class EntryOut(Out):
    id: int
    domain: str
    applies_to: AppliesTo
    source_id: int | None
    comment: str
    created_by_user_id: int | None
    created_at: datetime


class EntriesAdd(Strict):
    domains: list[Annotated[str, Field(max_length=300)]] = Field(min_length=1, max_length=10_000)
    applies_to: AppliesTo = AppliesTo.BOTH
    comment: str = Field(default="", max_length=200)


class EntriesAddResult(BaseModel):
    added: int
    duplicates: int = Field(description="Already present, or repeated within the request")
    invalid: int
    invalid_samples: list[str] = Field(description="Up to 20 rejected inputs")


class EntriesRemove(Strict):
    ids: list[int] = Field(default_factory=list, max_length=10_000)
    domains: list[Annotated[str, Field(max_length=300)]] = Field(default_factory=list, max_length=10_000)
    applies_to: AppliesTo | None = None  # restrict domain removal to one target

    @model_validator(mode="after")
    def _something(self) -> Self:
        if not self.ids and not self.domains:
            raise ValueError("give ids and/or domains")
        return self


class EntriesRemoveResult(BaseModel):
    removed: int
    not_found: int
    invalid: int


class BlocklistStats(BaseModel):
    total: int
    custom: int
    by_applies_to: dict[str, int]
    by_source: list[dict[str, Any]]


class JobOut(Out):
    id: str
    type: str
    status: JobStatus
    source_id: int | None
    progress: float
    counts: dict[str, int]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


# ------------------------------------------------------------------ Adaptive


def _tlds(values: list[str]) -> list[str]:
    out: dict[str, None] = {}
    for v in values:
        tld = normalize_tld(v)
        if not re.fullmatch(r"[a-z0-9-]{1,63}", tld) or tld.startswith("-") or tld.endswith("-"):
            raise ValueError(f"invalid TLD {v!r}")
        out[tld] = None
    return list(out)


def _keywords(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


class AdaptiveSettings(Strict):
    nxdomain_window_minutes: int = Field(default=10, ge=1, le=1440)
    nxdomain_threshold: int = Field(default=5, ge=1, le=10_000)
    suspicious_tlds: Annotated[list[str], Field(max_length=200), AfterValidator(_tlds)] = Field(
        default_factory=lambda: ["zip", "mov", "top", "xyz", "link", "click", "quest", "gq", "tk"]
    )
    # Matched against whole domain tokens (labels split on '-'), never substrings (AUDIT #42).
    tracker_keywords: Annotated[list[Keyword], Field(max_length=200), AfterValidator(_keywords)] = Field(
        default_factory=lambda: ["ads", "track", "pixel", "analytics", "telemetry"]
    )


class AdaptiveSettingsPatch(Strict):
    nxdomain_window_minutes: int | None = Field(default=None, ge=1, le=1440)
    nxdomain_threshold: int | None = Field(default=None, ge=1, le=10_000)
    suspicious_tlds: Annotated[list[str], Field(max_length=200), AfterValidator(_tlds)] | None = None
    tracker_keywords: Annotated[list[Keyword], Field(max_length=200), AfterValidator(_keywords)] | None = None


class SuggestionOut(Out):
    id: int
    domain: str
    reasons: list[str]
    score: int
    count: int
    details: dict[str, Any]
    first_seen: datetime
    last_seen: datetime
    status: SuggestionStatus
    decided_at: datetime | None


class SuggestionAccept(Strict):
    applies_to: AppliesTo = AppliesTo.DNS


# ------------------------------------------------------------------ Gateway


class GatewaySettings(Strict):
    """The engine's HTTPS dashboard gateway. It always listens on https_port/http_port (high ports from
    shared/ports.json); with use_standard_ports it also listens on 443/80, which DNS block_page needs
    (browsers only connect to 80/443) and which gives the dashboard a URL without a port."""

    https_port: Port = Field(default_factory=lambda: ports().gateway_https)
    http_port: Port = Field(default_factory=lambda: ports().gateway_http)
    use_standard_ports: bool = False

    @model_validator(mode="after")
    def _distinct(self) -> Self:
        if self.https_port == self.http_port:
            raise ValueError("https_port and http_port must differ")
        if self.use_standard_ports and {self.https_port, self.http_port} & {80, 443}:
            raise ValueError("with use_standard_ports, https_port/http_port must not be 80 or 443")
        return self


class GatewaySettingsPatch(Strict):
    https_port: Port | None = None
    http_port: Port | None = None
    use_standard_ports: bool | None = None


def dashboard_url(hostname: str, gateway: GatewaySettings) -> str:
    """https://<dashboard_hostname>:<https_port>/ (no port when the standard ports are on)."""
    port = "" if gateway.use_standard_ports else f":{gateway.https_port}"
    return f"https://{hostname}{port}/"


class GatewaySettingsOut(GatewaySettings):
    # every field is always present in responses (required in the generated client types)
    model_config = ConfigDict(extra="ignore", json_schema_serialization_defaults_required=True)

    dashboard_url: str = Field(description="Derived: the dashboard address browsers use")


# ------------------------------------------------------------------ System


class KillSwitchMode(StrEnum):
    """Windows Firewall rules the engine keeps in place (named SentinelProxy-*), so traffic cannot
    bypass it. The engine's own node.exe, loopback and the LAN are always exempt (unlike v1's
    block-everything rule, AUDIT #11)."""

    OFF = "off"
    # Outbound web traffic (TCP 80/443, and UDP 443 = QUIC) is blocked except through the engine.
    PROXY_ONLY = "proxy_only"
    # All outbound traffic is blocked except the engine, loopback and the LAN (DNS goes to the engine).
    FULL = "full"


class AccessMode(StrEnum):
    # Any client whose address is inside allowed_client_cidrs may use DNS and the proxy.
    LAN_OPEN = "lan_open"
    # Known devices only: the address must be inside allowed_client_cidrs AND the device must be
    # known (a device assignment by MAC or IP, or a MAC on the login allowlist). Loopback is always allowed.
    ALLOWLIST = "allowlist"


class FailMode(StrEnum):
    # What clients experience when the engine stops: fail_open restores the host's previous
    # DNS/proxy so traffic flows unfiltered; fail_closed keeps them pointed at the (dead) engine.
    FAIL_OPEN = "fail_open"
    FAIL_CLOSED = "fail_closed"


DEFAULT_CLIENT_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
)


def _cidrs(values: list[str]) -> list[str]:
    if not values:
        # Both access modes check the ranges; an empty list would lock out every device but this host.
        raise ValueError("at least one address range is required (this computer is always allowed)")
    out: dict[str, None] = {}
    for v in values:
        try:
            net = ipaddress.ip_network(v.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR {v!r}") from exc
        out[str(net)] = None
    return list(out)


CidrList = Annotated[list[str], Field(max_length=100), AfterValidator(_cidrs)]


class SystemSettings(Strict):
    set_system_dns_on_start: bool = True
    set_system_proxy_on_start: bool = True
    kill_switch_mode: KillSwitchMode = KillSwitchMode.OFF
    log_retention_days: int = Field(default=30, ge=1, le=3650)
    max_log_rows: int = Field(default=1_000_000, ge=1_000, le=100_000_000)
    dashboard_hostname: Domain = "sentinel.local"
    access_mode: AccessMode = AccessMode.LAN_OPEN
    allowed_client_cidrs: CidrList = Field(default_factory=lambda: list(DEFAULT_CLIENT_CIDRS))
    fail_mode: FailMode = FailMode.FAIL_OPEN


class SystemSettingsPatch(Strict):
    set_system_dns_on_start: bool | None = None
    set_system_proxy_on_start: bool | None = None
    kill_switch_mode: KillSwitchMode | None = None
    log_retention_days: int | None = Field(default=None, ge=1, le=3650)
    max_log_rows: int | None = Field(default=None, ge=1_000, le=100_000_000)
    dashboard_hostname: Domain | None = None
    access_mode: AccessMode | None = None
    allowed_client_cidrs: CidrList | None = None
    fail_mode: FailMode | None = None


class SystemSettingsOut(SystemSettings):
    model_config = ConfigDict(extra="ignore")

    kill_switch_enabled: bool = Field(description="Derived: kill_switch_mode != 'off'")


# ------------------------------------------------------------------ Config version + snapshot


class ConfigVersion(BaseModel):
    version: int
    updated_at: datetime


class DnsSnapshot(BaseModel):
    settings: DnsSettings
    upstreams: list[UpstreamOut] = Field(description="Failover order: ascending priority, then id")


class PoliciesSnapshot(BaseModel):
    profiles: list[ProfileOut]
    assignments: list[AssignmentOut]


class BlocklistsSnapshot(BaseModel):
    sources: list[SourceOut]
    stats: BlocklistStats


class AdaptiveSnapshot(BaseModel):
    settings: AdaptiveSettings
    ignored_domains: list[str]


class AccessSnapshot(BaseModel):
    allowed_macs: list[str] = Field(
        description="Distinct MACs on the login allowlist (used with access_mode=allowlist, with assignments)"
    )


class ConfigSnapshot(BaseModel):
    """Everything the engine needs, at one consistent config version (blocklist entries excluded)."""

    model_config = ConfigDict(extra="forbid")

    version: int
    generated_at: datetime
    dns: DnsSnapshot
    safesearch: SafeSearchOut
    proxy: ProxySettings
    gateway: GatewaySettings
    policies: PoliciesSnapshot
    blocklists: BlocklistsSnapshot
    adaptive: AdaptiveSnapshot
    system: SystemSettings
    access: AccessSnapshot
