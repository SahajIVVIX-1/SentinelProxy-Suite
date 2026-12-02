"""Versioned configuration snapshot for the engine (blocklist entries are exported separately in 4c)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.clock import clock
from sentinel_api.models.mac_allowlist import MacAllowlistEntry
from sentinel_api.schemas.config import (
    AccessSnapshot,
    AdaptiveSettings,
    AdaptiveSnapshot,
    AssignmentOut,
    BlocklistsSnapshot,
    ConfigSnapshot,
    DnsSettings,
    DnsSnapshot,
    GatewaySettings,
    PoliciesSnapshot,
    ProfileOut,
    ProxySettings,
    RewriteOut,
    SafeSearchOut,
    SafeSearchSettings,
    SourceOut,
    SystemSettings,
    UpstreamOut,
)
from sentinel_api.services import adaptive_service, blocklist_service, dns_service, policy_service
from sentinel_api.services.config_service import get_version, settings_documents


async def build_snapshot(db: AsyncSession) -> ConfigSnapshot:
    """All reads happen in one transaction, so (with SQLite WAL) the document is a consistent
    point-in-time view whose `version` matches its contents."""
    if db.in_transaction():
        await db.commit()
    async with db.begin():
        version, _ = await get_version(db)
        docs = await settings_documents(db)
        safesearch = docs["safesearch"]
        assert isinstance(safesearch, SafeSearchSettings)  # noqa: S101 - typed by SETTINGS_MODELS
        return ConfigSnapshot(
            version=version,
            generated_at=clock.now(),
            dns=DnsSnapshot(
                settings=DnsSettings.model_validate(docs["dns"].model_dump()),
                upstreams=[UpstreamOut.model_validate(u) for u in await dns_service.list_upstreams(db)],
            ),
            safesearch=SafeSearchOut(
                enabled=safesearch.enabled,
                rewrites=[RewriteOut.model_validate(r) for r in await dns_service.list_rewrites(db)],
            ),
            proxy=ProxySettings.model_validate(docs["proxy"].model_dump()),
            gateway=GatewaySettings.model_validate(docs["gateway"].model_dump()),
            policies=PoliciesSnapshot(
                profiles=[ProfileOut.model_validate(p) for p in await policy_service.list_profiles(db)],
                assignments=[
                    AssignmentOut.model_validate(a) for a in await policy_service.list_assignments(db)
                ],
            ),
            blocklists=BlocklistsSnapshot(
                sources=[SourceOut.model_validate(s) for s in await blocklist_service.list_sources(db)],
                stats=await blocklist_service.stats(db),
            ),
            adaptive=AdaptiveSnapshot(
                settings=AdaptiveSettings.model_validate(docs["adaptive"].model_dump()),
                ignored_domains=await adaptive_service.ignored_domains(db),
            ),
            system=SystemSettings.model_validate(docs["system"].model_dump()),
            access=AccessSnapshot(
                allowed_macs=list(
                    (
                        await db.scalars(
                            select(MacAllowlistEntry.mac).distinct().order_by(MacAllowlistEntry.mac)
                        )
                    ).all()
                )
            ),
        )
