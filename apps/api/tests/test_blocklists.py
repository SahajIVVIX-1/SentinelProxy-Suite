from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.core.domains import (
    InvalidDomainError,
    ListFormat,
    candidate_parents,
    covers,
    normalize_domain,
    parse_lines,
)
from sentinel_api.models.config import Job, JobStatus
from sentinel_api.services import fetch
from tests.conftest import Accounts
from tests.helpers import last_event, version

SOURCES = "/api/v1/blocklists/sources"
ENTRIES = "/api/v1/blocklists/entries"


# ------------------------------------------------------------------ pure domain rules


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM", "example.com"),
        ("example.com.", "example.com"),
        ("*.ads.example.com", "ads.example.com"),
        (".tracker.example", "tracker.example"),
        ("  sub.example.co.uk ", "sub.example.co.uk"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("a-b.example", "a-b.example"),
    ],
)
def test_normalize_domain(raw: str, expected: str) -> None:
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "localhost",
        "com",
        "1.2.3.4",
        "::1",
        "-bad.example",
        "bad-.example",
        "a..example",
        "exa mple.com",
        "http://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "example.123",
        "a" * 64 + ".example",
        ".".join(["a" * 60] * 5),
        "bad_underscore.example",
    ],
)
def test_normalize_domain_rejects(raw: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_domain(raw)


def test_subdomain_semantics() -> None:
    assert covers("example.com", "example.com")
    assert covers("example.com", "a.b.example.com")
    assert not covers("example.com", "badexample.com")
    assert not covers("a.example.com", "example.com")
    assert candidate_parents("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]


def test_parse_formats() -> None:
    hosts = [
        "# comment",
        "0.0.0.0 ads.example.com",
        "127.0.0.1 localhost",
        "0.0.0.0 bad_name",
        "1.2.3.4 nope.example",
        "::1 tracker.example # trailing",
        "",
        "0.0.0.0",  # noqa: S104 - hosts-file sinkhole line, not a bind
    ]
    assert [d for d, _ in parse_lines(hosts, ListFormat.HOSTS)] == [
        "ads.example.com",
        None,
        "tracker.example",
    ]
    domains = ["example.com", "  # x", "*.wild.example", "not valid", "Example.COM"]
    assert [d for d, _ in parse_lines(domains, ListFormat.DOMAINS)] == [
        "example.com",
        "wild.example",
        None,
        "example.com",
    ]
    adblock = [
        "! title",
        "[Adblock Plus]",
        "||ads.example.com^",
        "||tracker.example^$third-party",
        "@@||good.example^",
        "/banner/*",
        "||path.example/x",
        "||bad_name^",
    ]
    assert [d for d, _ in parse_lines(adblock, ListFormat.ADBLOCK)] == [
        "ads.example.com",
        "path.example",
        None,
    ]


# ------------------------------------------------------------------ custom entries


async def test_bulk_add_and_remove_counts(admin_client: Any, db: AsyncSession, accounts: Accounts) -> None:
    v0 = await version(admin_client)
    res = await admin_client.post(
        ENTRIES,
        json={
            "domains": [
                "Ads.Example",
                "ads.example",
                "*.ads.example",
                "tracker.example",
                "bad name",
                "1.2.3.4",
            ],
            "applies_to": "dns",
            "comment": "manual",
        },
    )
    assert res.status_code == 200, res.text
    assert res.json() == {
        "added": 2,
        "duplicates": 2,
        "invalid": 2,
        "invalid_samples": ["bad name", "1.2.3.4"],
    }
    again = (
        await admin_client.post(
            ENTRIES, json={"domains": ["ads.example", "new.example"], "applies_to": "dns"}
        )
    ).json()
    assert again["added"] == 1 and again["duplicates"] == 1
    other_target = (
        await admin_client.post(ENTRIES, json={"domains": ["ads.example"], "applies_to": "proxy"})
    ).json()
    assert other_target["added"] == 1  # same domain, different target
    assert await version(admin_client) == v0 + 3
    event = await last_event(db, "config.blocklist.entries.add")
    assert event.actor_user_id == accounts.admin.id

    none_added = (
        await admin_client.post(ENTRIES, json={"domains": ["ads.example"], "applies_to": "dns"})
    ).json()
    assert none_added["added"] == 0 and await version(admin_client) == v0 + 3  # no change, no bump

    listing = (await admin_client.get(ENTRIES, params={"applies_to": "dns", "custom": True})).json()
    assert listing["total"] == 3
    entry = next(e for e in listing["items"] if e["domain"] == "new.example")
    assert entry["comment"] == "" and entry["created_by_user_id"] == accounts.admin.id
    assert (await admin_client.get(ENTRIES, params={"q": "ADS"})).json()["total"] == 2

    removed = (
        await admin_client.post(
            f"{ENTRIES}/remove",
            json={
                "domains": ["ads.example", "missing.example", "not valid"],
                "applies_to": "dns",
                "ids": [entry["id"], 999999],
            },
        )
    ).json()
    assert removed == {"removed": 2, "not_found": 2, "invalid": 1}
    assert (await admin_client.get(ENTRIES)).json()[
        "total"
    ] == 2  # tracker.example (dns) + ads.example (proxy)
    assert await version(admin_client) == v0 + 4
    assert (await admin_client.post(f"{ENTRIES}/remove", json={})).status_code == 422
    assert (await admin_client.delete(f"{ENTRIES}/999999")).status_code == 404

    stats = (await admin_client.get("/api/v1/blocklists/stats")).json()
    assert stats["total"] == 2 and stats["custom"] == 2
    assert stats["by_applies_to"] == {"dns": 1, "proxy": 1, "both": 0}


async def test_entries_validation_and_access(admin_client: Any, viewer_client: Any) -> None:
    assert (await admin_client.post(ENTRIES, json={"domains": []})).status_code == 422
    assert (
        await admin_client.post(ENTRIES, json={"domains": ["a.example"], "applies_to": "nowhere"})
    ).status_code == 422
    assert (await viewer_client.get(ENTRIES)).status_code == 200
    assert (await viewer_client.post(ENTRIES, json={"domains": ["a.example"]})).status_code == 403
    admin_client.headers.pop("X-CSRF-Token")
    assert (await admin_client.post(ENTRIES, json={"domains": ["a.example"]})).status_code == 403


# ------------------------------------------------------------------ sources + jobs


async def _wait(app: FastAPI) -> None:
    await app.state.job_runner.wait_idle()


@pytest.mark.parametrize(
    ("fmt", "content", "expected"),
    [
        (
            "hosts",
            "# hosts\n0.0.0.0 a.example\n0.0.0.0 b.example\n127.0.0.1 localhost\n"
            "0.0.0.0 bad_name\n0.0.0.0 a.example\n",
            {"valid": 2, "invalid": 1, "duplicates_in_file": 1, "added": 2, "removed": 0, "total": 2},
        ),
        (
            "domains",
            "a.example\nb.example\nc.example\n# comment\nnot a domain\n",
            {"valid": 3, "invalid": 1, "duplicates_in_file": 0, "added": 3, "removed": 0, "total": 3},
        ),
        (
            "adblock",
            "! list\n||a.example^\n||b.example^$third-party\n@@||c.example^\n||d.example^\n",
            {"valid": 2, "invalid": 0, "duplicates_in_file": 0, "added": 2, "removed": 0, "total": 2},
        ),
    ],
)
async def test_file_import_formats(
    app: FastAPI, admin_client: Any, db: AsyncSession, fmt: str, content: str, expected: dict[str, int]
) -> None:
    source = (
        await admin_client.post(SOURCES, json={"name": f"list-{fmt}", "format": fmt, "applies_to": "dns"})
    ).json()
    v0 = await version(admin_client)
    res = await admin_client.post(
        f"{SOURCES}/{source['id']}/import", files={"file": ("list.txt", content.encode(), "text/plain")}
    )
    assert res.status_code == 202, res.text
    job_id = res.json()["id"]
    await _wait(app)
    job = (await admin_client.get(f"/api/v1/jobs/{job_id}")).json()
    assert job["status"] == "succeeded", job
    assert job["counts"] == expected and job["progress"] == 1.0
    src = (await admin_client.get(f"{SOURCES}/{source['id']}")).json()
    assert src["entry_count"] == expected["total"] and src["last_status"] == "ok"
    assert await version(admin_client) == v0 + 1
    event = await last_event(db, "config.blocklist.import")
    assert event.actor_username == "admin" and event.details is not None and event.details["job_id"] == job_id
    assert not list((Path(app.state.settings.data_dir) / "tmp").glob("*"))  # upload removed


async def test_reimport_replaces_entries_with_exact_counts(app: FastAPI, admin_client: Any) -> None:
    source = (
        await admin_client.post(SOURCES, json={"name": "replace", "format": "domains", "applies_to": "proxy"})
    ).json()
    url = f"{SOURCES}/{source['id']}/import"
    await admin_client.post(
        url, files={"file": ("a.txt", b"a.example\nb.example\nc.example\n", "text/plain")}
    )
    await _wait(app)
    res = await admin_client.post(
        url, files={"file": ("b.txt", b"b.example\nc.example\nd.example\ne.example\n", "text/plain")}
    )
    await _wait(app)
    counts = (await admin_client.get(f"/api/v1/jobs/{res.json()['id']}")).json()["counts"]
    assert counts["added"] == 2 and counts["removed"] == 1 and counts["total"] == 4
    domains = sorted(
        e["domain"]
        for e in (await admin_client.get(ENTRIES, params={"source_id": source["id"]})).json()["items"]
    )
    assert domains == ["b.example", "c.example", "d.example", "e.example"]
    assert all(e["applies_to"] == "proxy" for e in (await admin_client.get(ENTRIES)).json()["items"])
    v_before = await version(admin_client)
    same = await admin_client.post(
        url, files={"file": ("c.txt", b"b.example\nc.example\nd.example\ne.example\n", "text/plain")}
    )
    await _wait(app)
    assert (await admin_client.get(f"/api/v1/jobs/{same.json()['id']}")).json()["counts"]["added"] == 0
    assert await version(admin_client) == v_before  # identical content: no config change

    stats = (await admin_client.get("/api/v1/blocklists/stats")).json()
    assert stats["by_source"] == [{"source_id": source["id"], "name": "replace", "count": 4}]
    jobs = (await admin_client.get("/api/v1/jobs", params={"source_id": source["id"]})).json()
    assert jobs["total"] == 3
    # Deleting the source cascades its entries
    assert (await admin_client.delete(f"{SOURCES}/{source['id']}")).status_code == 204
    assert (await admin_client.get(ENTRIES)).json()["total"] == 0


async def test_one_active_job_per_source(app: FastAPI, admin_client: Any, db: AsyncSession) -> None:
    source = (await admin_client.post(SOURCES, json={"name": "busy", "format": "domains"})).json()
    db.add(Job(type="blocklist.import", status=JobStatus.RUNNING, source_id=source["id"], counts={}))
    await db.commit()
    res = await admin_client.post(
        f"{SOURCES}/{source['id']}/import", files={"file": ("x.txt", b"a.example\n", "text/plain")}
    )
    assert res.status_code == 409 and res.json()["error"]["code"] == "job_active"
    assert (await admin_client.delete(f"{SOURCES}/{source['id']}")).status_code == 409
    assert not list((Path(app.state.settings.data_dir) / "tmp").glob("*"))  # rejected upload cleaned up


async def test_source_crud_and_validation(admin_client: Any) -> None:
    res = await admin_client.post(
        SOURCES,
        json={
            "name": "remote",
            "url": "https://lists.example/hosts.txt",
            "format": "hosts",
            "refresh_interval_hours": 24,
        },
    )
    assert res.status_code == 201
    sid = res.json()["id"]
    assert (await admin_client.post(SOURCES, json={"name": "REMOTE"})).status_code == 409
    assert (
        await admin_client.post(SOURCES, json={"name": "f", "url": "ftp://x.example/l"})
    ).status_code == 422
    assert (await admin_client.post(SOURCES, json={"name": "f", "format": "csv"})).status_code == 422
    patched = (
        await admin_client.patch(f"{SOURCES}/{sid}", json={"enabled": False, "applies_to": "dns"})
    ).json()
    assert patched["enabled"] is False and patched["applies_to"] == "dns"
    assert (await admin_client.get(f"{SOURCES}/999")).status_code == 404
    local = (await admin_client.post(SOURCES, json={"name": "local"})).json()
    res = await admin_client.post(f"{SOURCES}/{local['id']}/sync")
    assert res.status_code == 409 and res.json()["error"]["code"] == "no_url"


async def test_url_sync_job_with_injected_fetcher(app: FastAPI, admin_client: Any) -> None:
    async def fake_download(url: str, dest: Path) -> int:
        dest.write_bytes(b"0.0.0.0 one.example\n0.0.0.0 two.example\n")  # noqa: ASYNC240 - test stub
        return 40

    app.state.blocklist_fetcher = fake_download
    source = (
        await admin_client.post(
            SOURCES, json={"name": "remote", "url": "https://lists.example/h", "format": "hosts"}
        )
    ).json()
    res = await admin_client.post(f"{SOURCES}/{source['id']}/sync")
    assert res.status_code == 202
    await _wait(app)
    job = (await admin_client.get(f"/api/v1/jobs/{res.json()['id']}")).json()
    assert job["status"] == "succeeded" and job["counts"]["added"] == 2


async def test_failed_sync_is_recorded(app: FastAPI, admin_client: Any) -> None:
    async def refused(url: str, dest: Path) -> int:
        raise fetch.FetchError("refusing lists.example: it resolves to a non-public address (10.0.0.1)")

    app.state.blocklist_fetcher = refused
    source = (
        await admin_client.post(SOURCES, json={"name": "evil", "url": "https://lists.example/h"})
    ).json()
    v0 = await version(admin_client)
    res = await admin_client.post(f"{SOURCES}/{source['id']}/sync")
    await _wait(app)
    job = (await admin_client.get(f"/api/v1/jobs/{res.json()['id']}")).json()
    assert job["status"] == "failed" and "non-public" in job["error"]
    src = (await admin_client.get(f"{SOURCES}/{source['id']}")).json()
    assert src["last_status"] == "failed" and "non-public" in src["last_error"]
    assert await version(admin_client) == v0
    assert (await admin_client.get("/api/v1/jobs/nope")).status_code == 404


async def test_upload_too_large_is_rejected(admin_client: Any) -> None:
    source = (await admin_client.post(SOURCES, json={"name": "big"})).json()
    big = b"a.example\n" * (5 * 1024 * 1024 + 1)  # just over 50 MB
    res = await admin_client.post(
        f"{SOURCES}/{source['id']}/import", files={"file": ("big.txt", big, "text/plain")}
    )
    assert res.status_code == 413


# ------------------------------------------------------------------ SSRF guard (fetch.download)


def _resolver(mapping: dict[str, list[str]]) -> Any:
    async def resolve(host: str, port: int) -> list[str]:
        if host not in mapping:
            raise OSError("no such host")
        return mapping[host]

    return resolve


@pytest.mark.parametrize(
    "addresses",
    [
        ["10.0.0.5"],
        ["127.0.0.1"],
        ["169.254.169.254"],
        ["192.168.1.1"],
        ["::1"],
        ["fe80::1"],
        ["100.64.0.1"],
        ["93.184.216.34", "10.0.0.5"],
    ],
)
async def test_ssrf_guard_refuses_private_resolution(tmp_path: Path, addresses: list[str]) -> None:
    with pytest.raises(fetch.FetchError, match="non-public"):
        await fetch.download(
            "https://lists.example/h", tmp_path / "out", resolver=_resolver({"lists.example": addresses})
        )


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("ftp://lists.example/h", "only http"),
        ("file:///etc/passwd", "only http"),
        ("http://127.0.0.1/x", "non-public"),
        ("http://user:pw@lists.example/", "credentials"),
        ("https://unknown.example/", "cannot resolve"),
    ],
)
async def test_ssrf_guard_url_rules(tmp_path: Path, url: str, message: str) -> None:
    with pytest.raises(fetch.FetchError, match=message):
        await fetch.download(url, tmp_path / "out", resolver=_resolver({"lists.example": ["93.184.216.34"]}))


async def test_download_pins_ip_and_follows_safe_redirects(tmp_path: Path) -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers["host"]))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "https://cdn.example/list.txt"})
        return httpx.Response(200, content=b"a.example\n")

    resolver = _resolver({"lists.example": ["93.184.216.34"], "cdn.example": ["151.101.1.1"]})
    written = await fetch.download(
        "https://lists.example/start",
        tmp_path / "out",
        resolver=resolver,
        transport=httpx.MockTransport(handler),
    )
    assert written == 10 and (tmp_path / "out").read_bytes() == b"a.example\n"
    assert seen == [
        ("93.184.216.34", "lists.example"),
        ("151.101.1.1", "cdn.example"),
    ]  # connected to vetted IPs


async def test_download_refuses_redirect_to_private(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://internal.example/admin"})

    resolver = _resolver({"lists.example": ["93.184.216.34"], "internal.example": ["10.1.2.3"]})
    with pytest.raises(fetch.FetchError, match="non-public"):
        await fetch.download(
            "https://lists.example/",
            tmp_path / "out",
            resolver=resolver,
            transport=httpx.MockTransport(handler),
        )


async def test_download_limits(tmp_path: Path) -> None:
    resolver = _resolver({"lists.example": ["93.184.216.34"]})

    def big(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 2048)

    with pytest.raises(fetch.FetchError, match="larger than"):
        await fetch.download(
            "https://lists.example/",
            tmp_path / "o",
            resolver=resolver,
            max_bytes=1024,
            transport=httpx.MockTransport(big),
        )

    def loop(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"location": "https://lists.example/again"})

    with pytest.raises(fetch.FetchError, match="too many redirects"):
        await fetch.download(
            "https://lists.example/", tmp_path / "o", resolver=resolver, transport=httpx.MockTransport(loop)
        )

    def status(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    with pytest.raises(fetch.FetchError, match="HTTP 404"):
        await fetch.download(
            "https://lists.example/", tmp_path / "o", resolver=resolver, transport=httpx.MockTransport(status)
        )

    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(fetch.FetchError, match="timed out"):
        await fetch.download(
            "https://lists.example/",
            tmp_path / "o",
            resolver=resolver,
            transport=httpx.MockTransport(timeout),
        )


async def test_default_resolver_and_public_ip_rules() -> None:
    import ipaddress

    assert fetch.is_public_ip(ipaddress.ip_address("93.184.216.34"))
    assert not fetch.is_public_ip(ipaddress.ip_address("::ffff:10.0.0.1"))
    assert "127.0.0.1" in await fetch.default_resolver(
        "localhost", 80
    ) or "::1" in await fetch.default_resolver("localhost", 80)
