"""Step 6a API follow-ups: TLS interception off by default (+ migration 0005), client access control
(access_mode / allowed_client_cidrs) and fail_mode in system settings, MAC allowlist in the snapshot.

check-ports: allow-file (the migration tests must use the old port values they migrate)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from sentinel_api.db import migrate
from sentinel_api.schemas.config import DEFAULT_CLIENT_CIDRS, ProxySettings, SystemSettings


def test_defaults() -> None:
    assert ProxySettings().tls_interception is False
    system = SystemSettings()
    assert system.access_mode == "lan_open"
    assert system.fail_mode == "fail_open"
    assert system.allowed_client_cidrs == list(DEFAULT_CLIENT_CIDRS)


async def test_system_access_settings_roundtrip(admin_client: Any, viewer_client: Any) -> None:
    got = (await viewer_client.get("/api/v1/system/settings")).json()
    assert got["access_mode"] == "lan_open" and got["fail_mode"] == "fail_open"
    assert "192.168.0.0/16" in got["allowed_client_cidrs"]

    v0 = (await admin_client.get("/api/v1/config/version")).json()["version"]
    res = await admin_client.patch(
        "/api/v1/system/settings",
        json={
            "access_mode": "allowlist",
            "fail_mode": "fail_closed",
            "allowed_client_cidrs": ["192.168.1.7/24", "10.0.0.0/8", "10.0.0.0/8", "fd00::/8"],
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["access_mode"] == "allowlist" and body["fail_mode"] == "fail_closed"
    # host bits dropped, duplicates removed, order kept
    assert body["allowed_client_cidrs"] == ["192.168.1.0/24", "10.0.0.0/8", "fd00::/8"]
    assert (await admin_client.get("/api/v1/config/version")).json()["version"] == v0 + 1

    # viewers can't change it
    denied = await viewer_client.patch("/api/v1/system/settings", json={"fail_mode": "fail_open"})
    assert denied.status_code == 403


@pytest.mark.parametrize(
    "patch",
    [
        {"access_mode": "everyone"},
        {"fail_mode": "maybe"},
        {"allowed_client_cidrs": ["not-a-cidr"]},
        {"allowed_client_cidrs": ["10.0.0.0/33"]},
        {"allowed_client_cidrs": [f"10.{i}.0.0/16" for i in range(101)]},
    ],
)
async def test_system_access_settings_validation(admin_client: Any, patch: dict[str, Any]) -> None:
    res = await admin_client.patch("/api/v1/system/settings", json=patch)
    assert res.status_code == 422, res.text


async def test_snapshot_has_access_and_mac_changes_bump_version(
    admin_client: Any, engine_client: Any
) -> None:
    me = (await admin_client.get("/api/v1/auth/me")).json()["user"]
    v0 = (await admin_client.get("/api/v1/config/version")).json()["version"]
    added = await admin_client.post(
        "/api/v1/mac-allowlist", json={"user_id": me["id"], "mac": "AA-BB-CC-DD-EE-01"}
    )
    assert added.status_code == 201, added.text
    v1 = (await admin_client.get("/api/v1/config/version")).json()["version"]
    assert v1 == v0 + 1

    snap = (await engine_client.get("/api/v1/engine/config")).json()
    assert snap["access"] == {"allowed_macs": ["aa:bb:cc:dd:ee:01"]}
    assert snap["system"]["access_mode"] == "lan_open"
    assert snap["proxy"]["tls_interception"] is False

    await admin_client.delete(f"/api/v1/mac-allowlist/{added.json()['id']}")
    assert (await admin_client.get("/api/v1/config/version")).json()["version"] == v1 + 1
    snap = (await engine_client.get("/api/v1/engine/config")).json()
    assert snap["access"] == {"allowed_macs": []}


# ------------------------------------------------------------------ migration 0005


def _db_at_0004(tmp_path: Path, proxy_doc: dict[str, Any] | None, audit_changes: list[dict[str, Any]]) -> str:
    path = tmp_path / "m.db"
    url = f"sqlite+aiosqlite:///{path.as_posix()}"
    migrate.upgrade(url, "0004")
    con = sqlite3.connect(path)
    con.execute(
        "INSERT OR IGNORE INTO config_meta (id, version, updated_at) VALUES (1, 7, '2026-12-01 00:00:00')"
    )
    con.execute("UPDATE config_meta SET version = 7 WHERE id = 1")
    if proxy_doc is not None:
        con.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES ('proxy', ?, '2026-12-01 00:00:00')",
            (json.dumps(proxy_doc),),
        )
    for changes in audit_changes:
        con.execute(
            "INSERT INTO audit_events (timestamp, action, target_type, target_id, result, details) "
            "VALUES ('2026-12-01 00:00:00', 'config.proxy.update', 'settings', 'proxy', 'success', ?)",
            (json.dumps({"changes": changes}),),
        )
    con.commit()
    con.close()
    return url


def _after(tmp_path: Path) -> tuple[dict[str, Any] | None, int]:
    con = sqlite3.connect(tmp_path / "m.db")
    row = con.execute("SELECT value FROM settings WHERE key = 'proxy'").fetchone()
    version = con.execute("SELECT version FROM config_meta WHERE id = 1").fetchone()[0]
    con.close()
    return (json.loads(row[0]) if row else None), version


def test_migration_resets_untouched_interception(tmp_path: Path) -> None:
    # an admin changed the port; tls_interception=true only came from the old default
    url = _db_at_0004(tmp_path, {"port": 8080, "tls_interception": True}, [{"port": [5309, 8080]}])
    migrate.upgrade(url, "0005")
    doc, version = _after(tmp_path)
    assert doc == {"port": 8080, "tls_interception": False}
    assert version == 8


def test_migration_keeps_deliberate_interception(tmp_path: Path) -> None:
    url = _db_at_0004(
        tmp_path,
        {"port": 5309, "tls_interception": True},
        [{"tls_interception": [False, True]}],
    )
    migrate.upgrade(url, "0005")
    doc, version = _after(tmp_path)
    assert doc is not None and doc["tls_interception"] is True
    assert version == 7


def test_migration_without_proxy_document(tmp_path: Path) -> None:
    url = _db_at_0004(tmp_path, None, [])
    migrate.upgrade(url, "0005")
    doc, version = _after(tmp_path)
    assert doc is None and version == 7


# ------------------------------------------------------------------ migration 0007 (port map)


def _db_at_0006(tmp_path: Path, docs: dict[str, dict[str, Any]], proxy_changes: list[dict[str, Any]]) -> str:
    path = tmp_path / "p.db"
    url = f"sqlite+aiosqlite:///{path.as_posix()}"
    migrate.upgrade(url, "0006")
    con = sqlite3.connect(path)
    con.execute(
        "INSERT OR IGNORE INTO config_meta (id, version, updated_at) VALUES (1, 3, '2026-12-01 00:00:00')"
    )
    con.execute("UPDATE config_meta SET version = 3 WHERE id = 1")
    for key, doc in docs.items():
        con.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, '2026-12-01 00:00:00')",
            (key, json.dumps(doc)),
        )
    for changes in proxy_changes:
        con.execute(
            "INSERT INTO audit_events (timestamp, action, target_type, target_id, result, details) "
            "VALUES ('2026-12-01 00:00:00', 'config.proxy.update', 'settings', 'proxy', 'success', ?)",
            (json.dumps({"changes": changes}),),
        )
    con.commit()
    con.close()
    return url


def _state_0007(tmp_path: Path) -> tuple[dict[str, Any], int, list[tuple[str, dict[str, Any]]]]:
    con = sqlite3.connect(tmp_path / "p.db")
    docs = {k: json.loads(v) for k, v in con.execute("SELECT key, value FROM settings")}
    version = con.execute("SELECT version FROM config_meta WHERE id = 1").fetchone()[0]
    events = [
        (a, json.loads(d))
        for a, d in con.execute("SELECT action, details FROM audit_events WHERE action LIKE '%.migrate'")
    ]
    con.close()
    return docs, version, events


def test_0007_moves_untouched_proxy_port_and_block_page(tmp_path: Path) -> None:
    url = _db_at_0006(
        tmp_path,
        {
            "proxy": {"port": 5309, "log_mode": "full_url"},
            "dns": {"block_response": "block_page", "listen_port": 53},
        },
        [{"log_mode": ["host_only", "full_url"]}],
    )
    migrate.upgrade(url)
    docs, version, events = _state_0007(tmp_path)
    assert docs["proxy"] == {"port": 5954, "log_mode": "full_url"}
    assert docs["dns"] == {"block_response": "null_ip", "listen_port": 53}
    assert "gateway" not in docs  # defaults apply until saved
    assert version == 4
    by_action = dict(events)
    assert by_action["config.proxy.migrate"]["changes"] == {"port": [5309, 5954]}
    dns_event = by_action["config.dns.migrate"]
    assert dns_event["changes"] == {"block_response": ["block_page", "null_ip"]}
    assert "use_standard_ports" in dns_event["reason"] and dns_event["migration"] == "0007"


def test_0007_keeps_chosen_values(tmp_path: Path) -> None:
    url = _db_at_0006(
        tmp_path,
        {
            "proxy": {"port": 5309},  # chosen: an admin moved it back to 5309
            "dns": {"block_response": "block_page"},
            "gateway": {"use_standard_ports": True},
        },
        [{"port": [8080, 5309]}],
    )
    migrate.upgrade(url)
    docs, version, events = _state_0007(tmp_path)
    assert docs["proxy"] == {"port": 5309}
    assert docs["dns"] == {"block_response": "block_page"}
    assert events == [] and version == 4


def test_0007_without_documents(tmp_path: Path) -> None:
    url = _db_at_0006(tmp_path, {}, [])
    migrate.upgrade(url)
    docs, version, events = _state_0007(tmp_path)
    assert docs == {} and events == [] and version == 4
