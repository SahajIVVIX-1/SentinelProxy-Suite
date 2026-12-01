"""Step 5b helper endpoints used by the management console.

- GET  /blocklists/check?domain=      (viewer)  is a domain blocked, and by which entry/source
- POST /adaptive/evaluate             (viewer)  which heuristic rules match a domain and why
- POST /dns/upstreams/{id}/test       (admin)   one real DNS query to the upstream (2 s timeout, rate-limited)
- POST /dns/upstreams/reorder         (admin)   set the failover order in one change
- GET  /system/ca-certificate         (viewer)  the PUBLIC root CA cert (json | pem | der); never the key
- GET  /system/about                  (viewer)  API / schema / engine versions
"""

from __future__ import annotations

import importlib.metadata
import platform
import time
from datetime import UTC, timedelta
from typing import Annotated, Literal

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fastapi import APIRouter, Query, Response
from sqlalchemy import select, text

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep, SettingsDep, UserDep
from sentinel_api.core.clock import clock
from sentinel_api.core.domains import InvalidDomainError, candidate_parents, normalize_domain
from sentinel_api.core.errors import AppError
from sentinel_api.core.heuristics import match_suspicious_tld, match_tracker_keyword
from sentinel_api.core.ratelimit import SlidingWindowLimiter
from sentinel_api.models.config import AdaptiveSuggestion, BlocklistEntry, BlocklistSource, DnsUpstream
from sentinel_api.models.events import EngineStatus
from sentinel_api.schemas.config import AdaptiveSettings, UpstreamOut
from sentinel_api.schemas.tools import (
    AboutInfo,
    BlocklistCheck,
    BlocklistMatch,
    CaCertificateInfo,
    EvaluateRequest,
    EvaluateResult,
    RuleResult,
    UpstreamOrder,
    UpstreamTestRequest,
    UpstreamTestResult,
)
from sentinel_api.services.config_service import get_settings, get_versions, record_change
from sentinel_api.services.self_audit_service import CA_CERT_RELATIVE

router = APIRouter(tags=["tools"])

UPSTREAM_TEST_TIMEOUT = 2.0
upstream_test_limiter = SlidingWindowLimiter(limit=10, window=timedelta(minutes=1))


def _domain(raw: str) -> str:
    try:
        return normalize_domain(raw)
    except InvalidDomainError as exc:
        raise AppError(422, "validation_error", f"Not a valid domain: {exc}") from exc


@router.get("/blocklists/check", response_model=BlocklistCheck, summary="Is a domain blocked, and by what")
async def check_domain(
    _: UserDep, db: DbDep, domain: Annotated[str, Query(min_length=1, max_length=300)]
) -> BlocklistCheck:
    host = _domain(domain)
    rows = (
        await db.execute(
            select(BlocklistEntry, BlocklistSource)
            .outerjoin(BlocklistSource, BlocklistEntry.source_id == BlocklistSource.id)
            .where(BlocklistEntry.domain.in_(candidate_parents(host)))
            .order_by(BlocklistEntry.domain.desc(), BlocklistEntry.id)
        )
    ).all()
    matches = []
    for entry, source in rows:
        enabled = source is None or source.enabled
        matches.append(
            BlocklistMatch(
                entry_id=entry.id,
                domain=entry.domain,
                applies_to=entry.applies_to,
                source_id=entry.source_id,
                source_name=source.name if source else None,
                source_enabled=enabled,
                effective=enabled,
            )
        )
    effective = [m for m in matches if m.effective]
    return BlocklistCheck(
        domain=host,
        blocked_dns=any(m.applies_to in ("dns", "both") for m in effective),
        blocked_proxy=any(m.applies_to in ("proxy", "both") for m in effective),
        matches=matches,
    )


@router.post(
    "/adaptive/evaluate", response_model=EvaluateResult, summary="Explain the heuristics for a domain"
)
async def evaluate_domain(body: EvaluateRequest, _: UserDep, db: DbDep) -> EvaluateResult:
    host = _domain(body.domain)
    settings = await get_settings(db, "adaptive", AdaptiveSettings)
    tld = match_suspicious_tld(host, settings.suspicious_tlds)
    keyword = match_tracker_keyword(host, settings.tracker_keywords)
    rules = [
        RuleResult(
            rule="suspiciousTld",
            matched=tld is not None,
            detail=f"TLD .{tld} is on the suspicious list"
            if tld
            else f"TLD .{host.rsplit('.', 1)[-1]} is not on the suspicious list",
        ),
        RuleResult(
            rule="trackerPattern",
            matched=keyword is not None,
            detail=f"Label token '{keyword}' matches a tracker keyword"
            if keyword
            else "No label token matches a tracker keyword (whole tokens: 'ads' never matches 'downloads')",
        ),
        RuleResult(
            rule="nxdomainSpike",
            matched=None,
            detail=(
                f"Live rule: suggested after {settings.nxdomain_threshold} NXDOMAIN answers within "
                f"{settings.nxdomain_window_minutes} minutes"
            ),
        ),
    ]
    covered = await db.scalar(
        select(BlocklistEntry.id).where(BlocklistEntry.domain.in_(candidate_parents(host))).limit(1)
    )
    suggestion = await db.scalar(select(AdaptiveSuggestion).where(AdaptiveSuggestion.domain == host))
    return EvaluateResult(
        domain=host,
        rules=rules,
        would_suggest=bool(tld or keyword) and covered is None,
        already_blocked=covered is not None,
        suggestion_status=suggestion.status.value if suggestion else None,
    )


@router.post(
    "/dns/upstreams/reorder",
    response_model=list[UpstreamOut],
    summary="(admin) Set the failover order: every upstream id, first = tried first",
)
async def reorder_upstreams(
    body: UpstreamOrder, principal: AdminDep, db: DbDep, ctx: CtxDep
) -> list[UpstreamOut]:
    upstreams = {u.id: u for u in (await db.scalars(select(DnsUpstream))).all()}
    if len(set(body.ids)) != len(body.ids) or set(body.ids) != set(upstreams):
        raise AppError(422, "validation_error", "ids must list every upstream exactly once")
    before = [u.id for u in sorted(upstreams.values(), key=lambda u: (u.priority, u.id))]
    if before != body.ids:
        for index, upstream_id in enumerate(body.ids):
            upstreams[upstream_id].priority = (index + 1) * 10
            upstreams[upstream_id].updated_at = clock.now()
        await record_change(
            db,
            actor=principal.user,
            ctx=ctx,
            action="config.dns.upstream.reorder",
            target_type="dns_upstream",
            details={"order": body.ids, "previous": before},
        )
        await db.commit()
    return [UpstreamOut.model_validate(upstreams[i]) for i in body.ids]


@router.post(
    "/dns/upstreams/{upstream_id}/test",
    response_model=UpstreamTestResult,
    summary="(admin) Send one DNS query to this upstream (2 s timeout; 10 tests/min per admin)",
)
async def run_upstream_test(
    upstream_id: int, principal: AdminDep, db: DbDep, body: UpstreamTestRequest | None = None
) -> UpstreamTestResult:
    req = body or UpstreamTestRequest()
    upstream = await db.get(DnsUpstream, upstream_id)
    if upstream is None:
        raise AppError(404, "not_found", "Upstream not found")
    if upstream.protocol != "udp":
        raise AppError(422, "unsupported_protocol", "Only UDP upstreams can be tested")
    qname = _domain(req.qname)
    wait = upstream_test_limiter.hit(principal.user.id)
    if wait is not None:
        raise AppError(429, "rate_limited", "Too many upstream tests", headers={"Retry-After": str(wait)})
    label = f"{upstream.address}:{upstream.port}"
    query = dns.message.make_query(qname, dns.rdatatype.from_text(req.qtype))
    started = time.perf_counter()
    try:
        answer = await dns.asyncquery.udp(
            query, upstream.address, port=upstream.port, timeout=UPSTREAM_TEST_TIMEOUT
        )
    except dns.exception.Timeout:
        return UpstreamTestResult(
            ok=False,
            upstream=label,
            qname=qname,
            qtype=req.qtype,
            latency_ms=None,
            rcode=None,
            answers=[],
            error=f"No answer within {UPSTREAM_TEST_TIMEOUT:g} s",
        )
    except (OSError, dns.exception.DNSException) as exc:
        return UpstreamTestResult(
            ok=False,
            upstream=label,
            qname=qname,
            qtype=req.qtype,
            latency_ms=None,
            rcode=None,
            answers=[],
            error=f"{type(exc).__name__}: {exc}"[:300],
        )
    latency = round((time.perf_counter() - started) * 1000, 1)
    rcode = dns.rcode.to_text(answer.rcode())
    answers = [rdata.to_text() for rrset in answer.answer for rdata in rrset][:10]
    return UpstreamTestResult(
        ok=rcode in ("NOERROR", "NXDOMAIN"),
        upstream=label,
        qname=qname,
        qtype=req.qtype,
        latency_ms=latency,
        rcode=rcode,
        answers=answers,
        error=None,
    )


@router.get("/system/about", response_model=AboutInfo, summary="Versions of the API, schema and engine")
async def about(_: UserDep, db: DbDep, settings: SettingsDep) -> AboutInfo:
    try:
        api_version = importlib.metadata.version("sentinel-api")
    except importlib.metadata.PackageNotFoundError:  # pragma: no cover - running from a source tree
        api_version = "dev"
    try:
        revision = await db.scalar(text("SELECT version_num FROM alembic_version"))
    except Exception:  # tables created without Alembic (tests)
        revision = None
    config_version, _dns, _proxy = await get_versions(db)
    status = await db.get(EngineStatus, 1)
    return AboutInfo(
        api_version=api_version,
        python_version=platform.python_version(),
        environment=settings.environment,
        schema_revision=revision,
        config_version=config_version,
        engine_version=status.engine_version if status else None,
    )


@router.get(
    "/system/ca-certificate",
    response_model=CaCertificateInfo,
    summary="The PUBLIC root CA certificate (format=json | pem | der). The private key is never served",
    responses={200: {"content": {"application/x-pem-file": {}, "application/x-x509-ca-cert": {}}}},
)
async def ca_certificate(
    _: UserDep,
    settings: SettingsDep,
    format_: Annotated[Literal["json", "pem", "der"], Query(alias="format")] = "json",
) -> CaCertificateInfo | Response:
    path = settings.data_dir / CA_CERT_RELATIVE
    if not path.is_file():
        if format_ == "json":
            return CaCertificateInfo(present=False)  # a normal state, not an error
        raise AppError(404, "ca_missing", "No root CA certificate yet. Run `pnpm ca:generate` on the host.")
    try:
        # Parse and re-serialize: only the certificate can come out, whatever else the file holds.
        cert = x509.load_pem_x509_certificate(path.read_bytes())
    except ValueError as exc:
        raise AppError(500, "ca_unreadable", "The root CA certificate file could not be parsed") from exc
    pem = cert.public_bytes(serialization.Encoding.PEM)
    if format_ == "pem":
        return Response(
            pem,
            media_type="application/x-pem-file",
            headers={"Content-Disposition": 'attachment; filename="sentinel-root-ca.crt"'},
        )
    if format_ == "der":
        return Response(
            cert.public_bytes(serialization.Encoding.DER),
            media_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": 'attachment; filename="sentinel-root-ca.cer"'},
        )
    not_after = cert.not_valid_after_utc
    return CaCertificateInfo(
        present=True,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=format(cert.serial_number, "X"),
        fingerprint_sha256=":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256())),
        not_before=cert.not_valid_before_utc,
        not_after=not_after,
        days_remaining=(not_after - clock.now().replace(tzinfo=UTC)).days,
        pem=pem.decode("ascii"),
    )
