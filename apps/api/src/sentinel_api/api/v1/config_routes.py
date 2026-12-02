"""Configuration endpoints. Viewers may read everything; only admins change anything (CSRF enforced)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated, BinaryIO

from fastapi import APIRouter, Depends, File, Query, Request, Response, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.concurrency import run_in_threadpool

from sentinel_api.api.deps import AdminDep, CtxDep, DbDep, SettingsDep, UserDep
from sentinel_api.core.errors import AppError
from sentinel_api.models.config import AppliesTo, SuggestionStatus
from sentinel_api.schemas.common import Page, PageParams, page_params
from sentinel_api.schemas.config import (
    AdaptiveSettings,
    AdaptiveSettingsPatch,
    AssignmentCreate,
    AssignmentOut,
    AssignmentUpdate,
    BlocklistStats,
    ConfigSnapshot,
    ConfigVersion,
    DnsSettings,
    DnsSettingsPatch,
    EntriesAdd,
    EntriesAddResult,
    EntriesRemove,
    EntriesRemoveResult,
    EntryOut,
    GatewaySettings,
    GatewaySettingsOut,
    GatewaySettingsPatch,
    JobOut,
    ProfileCreate,
    ProfileOut,
    ProfileUpdate,
    ProxySettings,
    ProxySettingsPatch,
    RewriteCreate,
    RewriteOut,
    RewriteUpdate,
    SafeSearchOut,
    SafeSearchSettings,
    SafeSearchSettingsPatch,
    SourceCreate,
    SourceOut,
    SourceUpdate,
    SuggestionAccept,
    SuggestionOut,
    SystemSettings,
    SystemSettingsOut,
    SystemSettingsPatch,
    UpstreamCreate,
    UpstreamOut,
    UpstreamUpdate,
    dashboard_url,
)
from sentinel_api.services import (
    adaptive_service,
    blocklist_service,
    config_service,
    dns_service,
    policy_service,
    snapshot_service,
)
from sentinel_api.services.jobs import JobRunner

PageDep = Annotated[PageParams, Depends(page_params)]
NO_CONTENT = status.HTTP_204_NO_CONTENT


def _runner(request: Request) -> JobRunner:
    runner: JobRunner = request.app.state.job_runner
    return runner


def _maker(request: Request) -> async_sessionmaker[AsyncSession]:
    maker: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    return maker


# ================================================================== config version / snapshot

config_router = APIRouter(prefix="/config", tags=["config"])


@config_router.get("/version", response_model=ConfigVersion)
async def config_version(_: UserDep, db: DbDep) -> ConfigVersion:
    version, updated_at = await config_service.get_version(db)
    return ConfigVersion(version=version, updated_at=updated_at)


@config_router.get("/snapshot", response_model=ConfigSnapshot, summary="Every config domain at one version")
async def config_snapshot(_: UserDep, db: DbDep) -> ConfigSnapshot:
    return await snapshot_service.build_snapshot(db)


# ================================================================== DNS

dns_router = APIRouter(prefix="/dns", tags=["dns"])


@dns_router.get("/settings", response_model=DnsSettings)
async def get_dns_settings(_: UserDep, db: DbDep) -> DnsSettings:
    return await config_service.get_settings(db, "dns", DnsSettings)


@dns_router.patch("/settings", response_model=DnsSettings)
async def patch_dns_settings(body: DnsSettingsPatch, p: AdminDep, db: DbDep, ctx: CtxDep) -> DnsSettings:
    return await config_service.update_settings(db, "dns", DnsSettings, body, actor=p.user, ctx=ctx)


@dns_router.get("/upstreams", response_model=list[UpstreamOut], summary="Upstreams in failover order")
async def list_upstreams(_: UserDep, db: DbDep) -> list[UpstreamOut]:
    return [UpstreamOut.model_validate(u) for u in await dns_service.list_upstreams(db)]


@dns_router.post("/upstreams", response_model=UpstreamOut, status_code=status.HTTP_201_CREATED)
async def create_upstream(body: UpstreamCreate, p: AdminDep, db: DbDep, ctx: CtxDep) -> UpstreamOut:
    return UpstreamOut.model_validate(await dns_service.create_upstream(db, body, actor=p.user, ctx=ctx))


@dns_router.patch("/upstreams/{upstream_id}", response_model=UpstreamOut)
async def update_upstream(
    upstream_id: int, body: UpstreamUpdate, p: AdminDep, db: DbDep, ctx: CtxDep
) -> UpstreamOut:
    return UpstreamOut.model_validate(
        await dns_service.update_upstream(db, upstream_id, body, actor=p.user, ctx=ctx)
    )


@dns_router.delete("/upstreams/{upstream_id}", status_code=NO_CONTENT)
async def delete_upstream(upstream_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await dns_service.delete_upstream(db, upstream_id, actor=p.user, ctx=ctx)
    return Response(status_code=NO_CONTENT)


# ================================================================== SafeSearch

safesearch_router = APIRouter(prefix="/safesearch", tags=["safesearch"])


async def _safesearch(db: AsyncSession) -> SafeSearchOut:
    settings = await config_service.get_settings(db, "safesearch", SafeSearchSettings)
    rewrites = [RewriteOut.model_validate(r) for r in await dns_service.list_rewrites(db)]
    return SafeSearchOut(enabled=settings.enabled, rewrites=rewrites)


@safesearch_router.get("", response_model=SafeSearchOut)
async def get_safesearch(_: UserDep, db: DbDep) -> SafeSearchOut:
    return await _safesearch(db)


@safesearch_router.patch("", response_model=SafeSearchOut)
async def patch_safesearch(
    body: SafeSearchSettingsPatch, p: AdminDep, db: DbDep, ctx: CtxDep
) -> SafeSearchOut:
    await config_service.update_settings(db, "safesearch", SafeSearchSettings, body, actor=p.user, ctx=ctx)
    return await _safesearch(db)


@safesearch_router.post("/rewrites", response_model=RewriteOut, status_code=status.HTTP_201_CREATED)
async def create_rewrite(body: RewriteCreate, p: AdminDep, db: DbDep, ctx: CtxDep) -> RewriteOut:
    return RewriteOut.model_validate(await dns_service.create_rewrite(db, body, actor=p.user, ctx=ctx))


@safesearch_router.patch("/rewrites/{rewrite_id}", response_model=RewriteOut)
async def update_rewrite(
    rewrite_id: int, body: RewriteUpdate, p: AdminDep, db: DbDep, ctx: CtxDep
) -> RewriteOut:
    return RewriteOut.model_validate(
        await dns_service.update_rewrite(db, rewrite_id, body, actor=p.user, ctx=ctx)
    )


@safesearch_router.delete("/rewrites/{rewrite_id}", status_code=NO_CONTENT)
async def delete_rewrite(rewrite_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await dns_service.delete_rewrite(db, rewrite_id, actor=p.user, ctx=ctx)
    return Response(status_code=NO_CONTENT)


# ================================================================== Proxy

proxy_router = APIRouter(prefix="/proxy", tags=["proxy"])


@proxy_router.get("/settings", response_model=ProxySettings)
async def get_proxy_settings(_: UserDep, db: DbDep) -> ProxySettings:
    return await config_service.get_settings(db, "proxy", ProxySettings)


@proxy_router.patch("/settings", response_model=ProxySettings)
async def patch_proxy_settings(
    body: ProxySettingsPatch, p: AdminDep, db: DbDep, ctx: CtxDep
) -> ProxySettings:
    return await config_service.update_settings(db, "proxy", ProxySettings, body, actor=p.user, ctx=ctx)


# ================================================================== Gateway

gateway_router = APIRouter(prefix="/gateway", tags=["gateway"])


async def _gateway_out(db: DbDep, gateway: GatewaySettings) -> GatewaySettingsOut:
    system = await config_service.get_settings(db, "system", SystemSettings)
    return GatewaySettingsOut(
        **gateway.model_dump(), dashboard_url=dashboard_url(system.dashboard_hostname, gateway)
    )


@gateway_router.get("/settings", response_model=GatewaySettingsOut)
async def get_gateway_settings(_: UserDep, db: DbDep) -> GatewaySettingsOut:
    return await _gateway_out(db, await config_service.get_settings(db, "gateway", GatewaySettings))


@gateway_router.patch("/settings", response_model=GatewaySettingsOut)
async def patch_gateway_settings(
    body: GatewaySettingsPatch, p: AdminDep, db: DbDep, ctx: CtxDep
) -> GatewaySettingsOut:
    updated = await config_service.update_settings(
        db, "gateway", GatewaySettings, body, actor=p.user, ctx=ctx
    )
    return await _gateway_out(db, updated)


# ================================================================== Policies

policies_router = APIRouter(prefix="/policies", tags=["policies"])


@policies_router.get("/profiles", response_model=list[ProfileOut])
async def list_profiles(_: UserDep, db: DbDep) -> list[ProfileOut]:
    return [ProfileOut.model_validate(x) for x in await policy_service.list_profiles(db)]


@policies_router.post("/profiles", response_model=ProfileOut, status_code=status.HTTP_201_CREATED)
async def create_profile(body: ProfileCreate, p: AdminDep, db: DbDep, ctx: CtxDep) -> ProfileOut:
    return ProfileOut.model_validate(await policy_service.create_profile(db, body, actor=p.user, ctx=ctx))


@policies_router.get("/profiles/{profile_id}", response_model=ProfileOut)
async def get_profile(profile_id: int, _: UserDep, db: DbDep) -> ProfileOut:
    return ProfileOut.model_validate(await policy_service.get_profile(db, profile_id))


@policies_router.patch("/profiles/{profile_id}", response_model=ProfileOut)
async def update_profile(
    profile_id: int, body: ProfileUpdate, p: AdminDep, db: DbDep, ctx: CtxDep
) -> ProfileOut:
    return ProfileOut.model_validate(
        await policy_service.update_profile(db, profile_id, body, actor=p.user, ctx=ctx)
    )


@policies_router.delete("/profiles/{profile_id}", status_code=NO_CONTENT)
async def delete_profile(profile_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await policy_service.delete_profile(db, profile_id, actor=p.user, ctx=ctx)
    return Response(status_code=NO_CONTENT)


@policies_router.get("/assignments", response_model=list[AssignmentOut])
async def list_assignments(_: UserDep, db: DbDep) -> list[AssignmentOut]:
    return [AssignmentOut.model_validate(x) for x in await policy_service.list_assignments(db)]


@policies_router.post("/assignments", response_model=AssignmentOut, status_code=status.HTTP_201_CREATED)
async def create_assignment(body: AssignmentCreate, p: AdminDep, db: DbDep, ctx: CtxDep) -> AssignmentOut:
    return AssignmentOut.model_validate(
        await policy_service.create_assignment(db, body, actor=p.user, ctx=ctx)
    )


@policies_router.patch("/assignments/{assignment_id}", response_model=AssignmentOut)
async def update_assignment(
    assignment_id: int, body: AssignmentUpdate, p: AdminDep, db: DbDep, ctx: CtxDep
) -> AssignmentOut:
    return AssignmentOut.model_validate(
        await policy_service.update_assignment(db, assignment_id, body, actor=p.user, ctx=ctx)
    )


@policies_router.delete("/assignments/{assignment_id}", status_code=NO_CONTENT)
async def delete_assignment(assignment_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await policy_service.delete_assignment(db, assignment_id, actor=p.user, ctx=ctx)
    return Response(status_code=NO_CONTENT)


# ================================================================== Blocklists

blocklists_router = APIRouter(prefix="/blocklists", tags=["blocklists"])
UPLOAD_CHUNK = 1024 * 1024


def _copy_limited(src: BinaryIO, dest: Path, limit: int) -> bool:
    """Copy an uploaded file to disk; False (and nothing left behind) if it exceeds `limit` bytes."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with dest.open("wb") as out:
        while chunk := src.read(UPLOAD_CHUNK):
            written += len(chunk)
            if written > limit:
                break
            out.write(chunk)
    if written > limit:
        dest.unlink(missing_ok=True)
        return False
    return True


@blocklists_router.get("/sources", response_model=list[SourceOut])
async def list_sources(_: UserDep, db: DbDep) -> list[SourceOut]:
    return [SourceOut.model_validate(s) for s in await blocklist_service.list_sources(db)]


@blocklists_router.post("/sources", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
async def create_source(body: SourceCreate, p: AdminDep, db: DbDep, ctx: CtxDep) -> SourceOut:
    return SourceOut.model_validate(await blocklist_service.create_source(db, body, actor=p.user, ctx=ctx))


@blocklists_router.get("/sources/{source_id}", response_model=SourceOut)
async def get_source(source_id: int, _: UserDep, db: DbDep) -> SourceOut:
    return SourceOut.model_validate(await blocklist_service.get_source(db, source_id))


@blocklists_router.patch("/sources/{source_id}", response_model=SourceOut)
async def update_source(source_id: int, body: SourceUpdate, p: AdminDep, db: DbDep, ctx: CtxDep) -> SourceOut:
    return SourceOut.model_validate(
        await blocklist_service.update_source(db, source_id, body, actor=p.user, ctx=ctx)
    )


@blocklists_router.delete("/sources/{source_id}", status_code=NO_CONTENT)
async def delete_source(source_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    await blocklist_service.delete_source(db, source_id, actor=p.user, ctx=ctx)
    return Response(status_code=NO_CONTENT)


@blocklists_router.post(
    "/sources/{source_id}/sync",
    response_model=JobOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Download the source URL (SSRF-guarded) and replace its entries in a background job",
)
async def sync_source(
    source_id: int, p: AdminDep, db: DbDep, ctx: CtxDep, settings: SettingsDep, request: Request
) -> JobOut:
    job = await blocklist_service.start_sync(
        db,
        _runner(request),
        _maker(request),
        source_id,
        actor=p.user,
        ctx=ctx,
        work_dir=settings.data_dir / "tmp",
        fetcher=getattr(request.app.state, "blocklist_fetcher", None),
        notify=request.app.state.hub.publish,
    )
    return JobOut.model_validate(job)


@blocklists_router.post(
    "/sources/{source_id}/import",
    response_model=JobOut,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Upload a list file (max 50 MB) that replaces the source's entries, in a background job",
)
async def import_source_file(
    source_id: int,
    p: AdminDep,
    db: DbDep,
    ctx: CtxDep,
    settings: SettingsDep,
    request: Request,
    file: Annotated[UploadFile, File(description="hosts / domains / adblock list, UTF-8")],
) -> JobOut:
    await blocklist_service.get_source(db, source_id)
    dest = settings.data_dir / "tmp" / f"upload-{source_id}-{uuid.uuid4().hex}.txt"
    # Copy off the event loop (up to 50 MB of disk I/O).
    if not await run_in_threadpool(_copy_limited, file.file, dest, blocklist_service.MAX_IMPORT_BYTES):
        raise AppError(413, "payload_too_large", "Import file exceeds 50 MB")
    job = await blocklist_service.start_import(
        db,
        _runner(request),
        _maker(request),
        source_id,
        dest,
        actor=p.user,
        ctx=ctx,
        notify=request.app.state.hub.publish,
    )
    return JobOut.model_validate(job)


@blocklists_router.get("/entries", response_model=Page[EntryOut])
async def list_entries(
    _: UserDep,
    db: DbDep,
    page: PageDep,
    applies_to: AppliesTo | None = None,
    source_id: Annotated[int | None, Query(ge=1)] = None,
    custom: bool | None = None,
    q: Annotated[str | None, Query(max_length=253, description="Domain contains")] = None,
) -> Page[EntryOut]:
    items, total = await blocklist_service.list_entries(
        db,
        limit=page.limit,
        offset=page.offset,
        applies_to=applies_to,
        source_id=source_id,
        custom=custom,
        q=q,
    )
    return Page(
        items=[EntryOut.model_validate(e) for e in items], total=total, limit=page.limit, offset=page.offset
    )


@blocklists_router.post("/entries", response_model=EntriesAddResult, summary="Add custom entries (bulk)")
async def add_entries(body: EntriesAdd, p: AdminDep, db: DbDep, ctx: CtxDep) -> EntriesAddResult:
    return await blocklist_service.add_custom_entries(db, body, actor=p.user, ctx=ctx)


@blocklists_router.post(
    "/entries/remove", response_model=EntriesRemoveResult, summary="Remove custom entries (bulk)"
)
async def remove_entries(body: EntriesRemove, p: AdminDep, db: DbDep, ctx: CtxDep) -> EntriesRemoveResult:
    return await blocklist_service.remove_custom_entries(db, body, actor=p.user, ctx=ctx)


@blocklists_router.delete("/entries/{entry_id}", status_code=NO_CONTENT, summary="Remove one custom entry")
async def delete_entry(entry_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> Response:
    result = await blocklist_service.remove_custom_entries(
        db, EntriesRemove(ids=[entry_id]), actor=p.user, ctx=ctx
    )
    if not result.removed:
        raise AppError(
            404, "not_found", "Custom entry not found (source entries are managed by their source)"
        )
    return Response(status_code=NO_CONTENT)


@blocklists_router.get("/stats", response_model=BlocklistStats)
async def blocklist_stats(_: UserDep, db: DbDep) -> BlocklistStats:
    return await blocklist_service.stats(db)


jobs_router = APIRouter(prefix="/jobs", tags=["jobs"])


@jobs_router.get("", response_model=Page[JobOut])
async def list_jobs(
    _: UserDep, db: DbDep, page: PageDep, source_id: Annotated[int | None, Query(ge=1)] = None
) -> Page[JobOut]:
    items, total = await blocklist_service.list_jobs(
        db, limit=page.limit, offset=page.offset, source_id=source_id
    )
    return Page(
        items=[JobOut.model_validate(j) for j in items], total=total, limit=page.limit, offset=page.offset
    )


@jobs_router.get("/{job_id}", response_model=JobOut)
async def get_job(job_id: str, _: UserDep, db: DbDep) -> JobOut:
    return JobOut.model_validate(await blocklist_service.get_job(db, job_id))


# ================================================================== Adaptive

adaptive_router = APIRouter(prefix="/adaptive", tags=["adaptive"])


@adaptive_router.get("/settings", response_model=AdaptiveSettings)
async def get_adaptive_settings(_: UserDep, db: DbDep) -> AdaptiveSettings:
    return await config_service.get_settings(db, "adaptive", AdaptiveSettings)


@adaptive_router.patch("/settings", response_model=AdaptiveSettings)
async def patch_adaptive_settings(
    body: AdaptiveSettingsPatch, p: AdminDep, db: DbDep, ctx: CtxDep
) -> AdaptiveSettings:
    return await config_service.update_settings(db, "adaptive", AdaptiveSettings, body, actor=p.user, ctx=ctx)


@adaptive_router.get("/suggestions", response_model=Page[SuggestionOut])
async def list_suggestions(
    _: UserDep,
    db: DbDep,
    page: PageDep,
    status_: Annotated[SuggestionStatus | None, Query(alias="status")] = None,
) -> Page[SuggestionOut]:
    items, total = await adaptive_service.list_suggestions(
        db, limit=page.limit, offset=page.offset, status=status_
    )
    return Page(
        items=[SuggestionOut.model_validate(s) for s in items],
        total=total,
        limit=page.limit,
        offset=page.offset,
    )


@adaptive_router.post("/suggestions/{suggestion_id}/accept", response_model=SuggestionOut)
async def accept_suggestion(
    suggestion_id: int, p: AdminDep, db: DbDep, ctx: CtxDep, body: SuggestionAccept | None = None
) -> SuggestionOut:
    applies_to = body.applies_to if body else AppliesTo.DNS
    return SuggestionOut.model_validate(
        await adaptive_service.accept(db, suggestion_id, applies_to, actor=p.user, ctx=ctx)
    )


@adaptive_router.post("/suggestions/{suggestion_id}/dismiss", response_model=SuggestionOut)
async def dismiss_suggestion(suggestion_id: int, p: AdminDep, db: DbDep, ctx: CtxDep) -> SuggestionOut:
    return SuggestionOut.model_validate(
        await adaptive_service.dismiss(db, suggestion_id, actor=p.user, ctx=ctx)
    )


# ================================================================== System

system_router = APIRouter(prefix="/system", tags=["system"])


def _system_out(settings: SystemSettings) -> SystemSettingsOut:
    return SystemSettingsOut(**settings.model_dump(), kill_switch_enabled=settings.kill_switch_mode != "off")


@system_router.get("/settings", response_model=SystemSettingsOut, summary="Desired host state for the engine")
async def get_system_settings(_: UserDep, db: DbDep) -> SystemSettingsOut:
    return _system_out(await config_service.get_settings(db, "system", SystemSettings))


@system_router.patch("/settings", response_model=SystemSettingsOut)
async def patch_system_settings(
    body: SystemSettingsPatch, p: AdminDep, db: DbDep, ctx: CtxDep
) -> SystemSettingsOut:
    return _system_out(
        await config_service.update_settings(db, "system", SystemSettings, body, actor=p.user, ctx=ctx)
    )


ROUTERS = (
    config_router,
    dns_router,
    safesearch_router,
    proxy_router,
    gateway_router,
    policies_router,
    blocklists_router,
    jobs_router,
    adaptive_router,
    system_router,
)
