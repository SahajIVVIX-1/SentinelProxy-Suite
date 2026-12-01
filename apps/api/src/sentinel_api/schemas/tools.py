"""Schemas for the Step 5b helper endpoints (check a domain, evaluate heuristics, test upstreams, CA)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class BlocklistMatch(BaseModel):
    entry_id: int
    domain: str = Field(description="The entry that matched (the domain itself or a parent)")
    applies_to: str
    source_id: int | None
    source_name: str | None = Field(description="None for custom entries")
    source_enabled: bool
    effective: bool = Field(description="Custom entries, or entries from an enabled source")


class BlocklistCheck(BaseModel):
    domain: str
    blocked_dns: bool
    blocked_proxy: bool
    matches: list[BlocklistMatch]


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(min_length=1, max_length=300)


class RuleResult(BaseModel):
    rule: str = Field(description="suspiciousTld | trackerPattern | nxdomainSpike")
    matched: bool | None = Field(description="None when the rule needs live traffic to decide")
    detail: str


class EvaluateResult(BaseModel):
    domain: str
    rules: list[RuleResult]
    would_suggest: bool = Field(description="A static rule matches and the domain is not already blocked")
    already_blocked: bool
    suggestion_status: str | None = Field(description="Status of an existing suggestion for this domain")


class UpstreamTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    qname: str = Field("example.com", max_length=253)
    qtype: str = Field("A", pattern=r"^(A|AAAA|MX|TXT|NS|CNAME|HTTPS)$")


class UpstreamTestResult(BaseModel):
    ok: bool
    upstream: str
    qname: str
    qtype: str
    latency_ms: float | None
    rcode: str | None
    answers: list[str]
    error: str | None


class UpstreamOrder(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[int] = Field(min_length=1, max_length=200, description="Every upstream id, in the new order")


class AboutInfo(BaseModel):
    api_version: str
    python_version: str
    environment: str
    schema_revision: str | None = Field(description="Alembic revision of the database")
    config_version: int
    engine_version: str | None = Field(description="From the last heartbeat; None if never seen")


class CaCertificateInfo(BaseModel):
    present: bool = Field(description="False until `pnpm ca:generate` has created the root CA")
    subject: str | None = None
    issuer: str | None = None
    serial: str | None = None
    fingerprint_sha256: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    pem: str | None = None
