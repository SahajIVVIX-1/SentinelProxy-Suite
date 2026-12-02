from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.config import API_ROOT
from sentinel_api.core.heuristics import domain_tokens, match_suspicious_tld, match_tracker_keyword
from sentinel_api.models.config import AdaptiveSuggestion
from sentinel_api.schemas.config import ConfigSnapshot
from sentinel_api.services.seed import BUILTIN_PROFILES, PROFILE_COMMON, safesearch_rewrites
from tests.conftest import Accounts
from tests.helpers import last_event, version

KEYWORDS = ["ads", "track", "pixel", "analytics", "telemetry"]


# ------------------------------------------------------------------ tracker matcher (pure)


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("ads.example.com", "ads"),
        ("my-ads.example.com", "ads"),
        ("cdn.ads-server.net", "ads"),
        ("downloads.example.com", None),  # AUDIT #42: was a false positive in v1
        ("uploads.example.com", None),
        ("roads.example.com", None),
        ("soundtrack.example.com", None),
        ("track.example.com", "track"),
        ("pixel.facebook.com", "pixel"),
        ("google-analytics.com", "analytics"),
        ("telemetry.microsoft.com", "telemetry"),
        ("ADS.EXAMPLE.COM.", "ads"),
        ("example.com", None),
    ],
)
def test_tracker_label_boundaries(domain: str, expected: str | None) -> None:
    assert match_tracker_keyword(domain, KEYWORDS) == expected


def test_tokens_and_tlds() -> None:
    assert domain_tokens("a-b.c.example") == {"a", "b", "c", "example"}
    assert match_suspicious_tld("evil.zip", [".zip", "top"]) == "zip"
    assert match_suspicious_tld("zip.example.com", ["zip"]) is None
    assert match_suspicious_tld("example.top.", ["TOP"]) == "top"


# ------------------------------------------------------------------ suggestions


async def _suggestions(db: AsyncSession) -> list[AdaptiveSuggestion]:
    rows = [
        AdaptiveSuggestion(
            domain="nx.bad.example", reasons=["nxdomainSpike"], score=7, count=7, details={"count": 7}
        ),
        AdaptiveSuggestion(
            domain="ads.sketchy.zip", reasons=["suspiciousTld", "trackerPattern"], score=3, count=3
        ),
    ]
    db.add_all(rows)
    await db.commit()
    return rows


async def test_accept_creates_entry_once(admin_client: Any, db: AsyncSession, accounts: Accounts) -> None:
    first, _ = await _suggestions(db)
    listing = (await admin_client.get("/api/v1/adaptive/suggestions", params={"status": "pending"})).json()
    assert [s["domain"] for s in listing["items"]] == ["nx.bad.example", "ads.sketchy.zip"]  # by score
    v0 = await version(admin_client)
    res = await admin_client.post(
        f"/api/v1/adaptive/suggestions/{first.id}/accept", json={"applies_to": "both"}
    )
    assert res.status_code == 200 and res.json()["status"] == "accepted"
    assert await version(admin_client) == v0 + 1  # accept = ONE change (entry + status)
    entries = (await admin_client.get("/api/v1/blocklists/entries")).json()["items"]
    assert [(e["domain"], e["applies_to"], e["comment"]) for e in entries] == [
        ("nx.bad.example", "both", "adaptive suggestion")
    ]
    event = await last_event(db, "config.adaptive.accept")
    assert event.actor_user_id == accounts.admin.id
    again = await admin_client.post(f"/api/v1/adaptive/suggestions/{first.id}/accept")
    assert again.status_code == 409 and again.json()["error"]["code"] == "already_decided"
    assert (await admin_client.post("/api/v1/adaptive/suggestions/999/accept")).status_code == 404


async def test_dismiss_goes_to_ignored_list(admin_client: Any, viewer_client: Any, db: AsyncSession) -> None:
    _, second = await _suggestions(db)
    assert (await viewer_client.post(f"/api/v1/adaptive/suggestions/{second.id}/dismiss")).status_code == 403
    v0 = await version(admin_client)
    res = await admin_client.post(f"/api/v1/adaptive/suggestions/{second.id}/dismiss")
    assert res.json()["status"] == "dismissed" and res.json()["decided_at"]
    assert await version(admin_client) == v0 + 1
    snapshot = (await admin_client.get("/api/v1/config/snapshot")).json()
    assert snapshot["adaptive"]["ignored_domains"] == ["ads.sketchy.zip"]
    assert (await admin_client.get("/api/v1/adaptive/suggestions", params={"status": "dismissed"})).json()[
        "total"
    ] == 1
    assert (await viewer_client.get("/api/v1/adaptive/suggestions")).json()["total"] == 2


# ------------------------------------------------------------------ snapshot


async def test_snapshot_is_complete_valid_and_versioned(admin_client: Any, viewer_client: Any) -> None:
    await admin_client.post("/api/v1/dns/upstreams", json={"name": "b", "address": "8.8.8.8", "priority": 50})
    await admin_client.post("/api/v1/dns/upstreams", json={"name": "a", "address": "1.1.1.1", "priority": 10})
    await admin_client.patch("/api/v1/proxy/settings", json={"tls_interception": False})
    await admin_client.post("/api/v1/blocklists/sources", json={"name": "src"})
    await admin_client.post("/api/v1/blocklists/entries", json={"domains": ["x.example"]})

    res = await viewer_client.get("/api/v1/config/snapshot")  # viewers may read
    assert res.status_code == 200
    raw = res.json()
    snapshot = ConfigSnapshot.model_validate(raw)  # strict model (extra=forbid)
    assert snapshot.version == (await viewer_client.get("/api/v1/config/version")).json()["version"]
    assert [u.name for u in snapshot.dns.upstreams] == ["a", "b"]
    assert snapshot.proxy.tls_interception is False
    assert {p.name for p in snapshot.policies.profiles} == {"kids", "guest", "work"}
    assert len(snapshot.safesearch.rewrites) == len(safesearch_rewrites())
    assert snapshot.blocklists.stats.total == 1 and snapshot.blocklists.sources[0].name == "src"
    assert "entries" not in raw["blocklists"]  # entries are exported separately (4c)
    assert set(raw) == {
        "version",
        "generated_at",
        "dns",
        "safesearch",
        "proxy",
        "gateway",
        "policies",
        "blocklists",
        "adaptive",
        "system",
        "access",
    }


def test_migration_seed_equals_seed_module() -> None:
    def load(rev: str) -> Any:
        path = next((API_ROOT / "alembic" / "versions").glob(f"*_{rev}_*.py"))
        spec = importlib.util.spec_from_file_location(f"mig{rev}", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    m2, m3 = load("0002"), load("0003")
    # 0002 + 0003 together seed exactly what services/seed.py describes, without overlap
    hosts2 = {r["host"] for r in m2.SEED_SAFESEARCH_REWRITES}
    hosts3 = {r["host"] for r in m3.SEED_SAFESEARCH_REWRITES_0003}
    assert not hosts2 & hosts3
    combined = sorted(
        [*m2.SEED_SAFESEARCH_REWRITES, *m3.SEED_SAFESEARCH_REWRITES_0003], key=lambda r: r["host"]
    )
    assert combined == sorted(safesearch_rewrites(), key=lambda r: r["host"])
    assert [{**p, **PROFILE_COMMON} for p in BUILTIN_PROFILES] == m2.SEED_PROFILES
    from sentinel_api.services.seed import GOOGLE_DOMAINS

    assert len(GOOGLE_DOMAINS) == 187 and GOOGLE_DOMAINS[0] == "google.com"
    assert Path(next((API_ROOT / "alembic" / "versions").glob("*_0003_*.py"))).name.startswith(
        "20261201_0003"
    )
