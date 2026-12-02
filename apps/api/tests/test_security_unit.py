from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import bcrypt
import pytest
from pydantic import ValidationError

from sentinel_api.core import security
from sentinel_api.core.config import Settings
from sentinel_api.core.net import resolve_client_ip
from tests.conftest import ADMIN_PW, Accounts, ClientFactory, do_login, make_settings

TRUSTED = (ipaddress.ip_network("10.0.0.9/32"), ipaddress.ip_network("172.16.0.0/12"))


@pytest.mark.parametrize(
    ("peer", "xff", "trusted", "expected"),
    [
        ("10.0.0.5", "1.2.3.4", (), "10.0.0.5"),  # no trusted proxies: header ignored
        ("10.0.0.5", "1.2.3.4", TRUSTED, "10.0.0.5"),  # peer not trusted: header ignored
        ("10.0.0.9", "1.2.3.4", TRUSTED, "1.2.3.4"),  # trusted proxy: header honored
        ("10.0.0.9", "6.6.6.6, 1.2.3.4", TRUSTED, "1.2.3.4"),  # client-supplied left part ignored
        ("10.0.0.9", "1.2.3.4, 172.16.5.5", TRUSTED, "1.2.3.4"),  # skip trusted hops from the right
        ("10.0.0.9", "garbage, 1.2.3.4", TRUSTED, "1.2.3.4"),
        ("10.0.0.9", "1.2.3.4, garbage", TRUSTED, "10.0.0.9"),  # malformed hop: stop trusting
        ("10.0.0.9", "172.16.0.1", TRUSTED, "10.0.0.9"),  # everything trusted: fall back to peer
        ("10.0.0.9", "[2001:db8::1]:443", TRUSTED, "2001:db8::1"),
        ("10.0.0.9", "5.6.7.8:1234", TRUSTED, "5.6.7.8"),
        ("::ffff:10.0.0.9", "1.2.3.4", TRUSTED, "1.2.3.4"),  # v4-mapped peer
        ("10.0.0.9", None, TRUSTED, "10.0.0.9"),
        (None, "1.2.3.4", TRUSTED, "unknown"),
        ("testclient", "1.2.3.4", TRUSTED, "testclient"),
    ],
)
def test_resolve_client_ip(peer: str | None, xff: str | None, trusted: Any, expected: str) -> None:
    assert resolve_client_ip(peer, xff, trusted) == expected


class TestTrustedProxyEndToEnd:
    @pytest.fixture
    def settings_overrides(self) -> dict[str, Any]:
        return {"trusted_proxies": "10.0.0.9"}

    async def test_xff_honored_only_from_trusted_peer(
        self, make_client: ClientFactory, accounts: Accounts
    ) -> None:
        via_proxy = make_client("10.0.0.9")
        via_proxy.headers["X-Forwarded-For"] = "203.0.113.7"
        await do_login(via_proxy, "admin", ADMIN_PW)
        assert (await via_proxy.get("/api/v1/auth/me")).json()["session"]["ip"] == "203.0.113.7"

        direct = make_client("10.0.0.5")
        direct.headers["X-Forwarded-For"] = "203.0.113.7"
        await do_login(direct, "admin", ADMIN_PW)
        assert (await direct.get("/api/v1/auth/me")).json()["session"]["ip"] == "10.0.0.5"


def test_password_policy() -> None:
    assert security.validate_password("x" * 12) == "x" * 12
    for bad in ("x" * 11, "x" * 129):
        with pytest.raises(security.PolicyError):
            security.validate_password(bad)
    with pytest.raises(security.PolicyError):
        security.validate_password("SomeUser-12345", username="someuser-12345")
    with pytest.raises(security.PolicyError):
        security.validate_password(123)  # type: ignore[arg-type]


def test_username_policy() -> None:
    for ok in ("abc", "a.b-c_d", "A" * 32):
        assert security.validate_username(ok) == ok
    for bad in ("ab", "A" * 33, "x y", "x@y", "", "ünï"):
        with pytest.raises(security.PolicyError):
            security.validate_username(bad)


def test_hashing_and_legacy_verification() -> None:
    h = security.hash_password("correct horse battery")
    assert h.startswith("$argon2id$")
    assert security.verify_password("correct horse battery", h).valid
    assert security.verify_password("correct horse battery", h).new_hash is None
    assert not security.verify_password("wrong", h).valid
    legacy = bcrypt.hashpw(b"legacy-pass", bcrypt.gensalt(rounds=4)).decode()
    result = security.verify_password("legacy-pass", legacy)
    assert result.valid and result.new_hash and result.new_hash.startswith("$argon2id$")
    assert security.is_legacy_hash(legacy) and not security.is_legacy_hash(h)
    # Never raises on garbage / missing / bcrypt >72 bytes
    assert not security.verify_password("x", "not-a-hash").valid
    assert not security.verify_password("x", None).valid
    assert not security.verify_password("p" * 100, legacy).valid


def test_tokens() -> None:
    a, b = security.new_session_token(), security.new_session_token()
    assert a != b and len(a) >= 43
    assert len(security.hash_token(a)) == 64
    csrf = security.csrf_token_for(security.hash_token(a), "k" * 40)
    assert csrf == security.csrf_token_for(security.hash_token(a), "k" * 40)
    assert csrf != security.csrf_token_for(security.hash_token(b), "k" * 40)
    assert csrf != security.csrf_token_for(security.hash_token(a), "j" * 40)
    assert security.constant_time_equals("a", "a") and not security.constant_time_equals("a", None)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"session_secret": "short"}, "at least 32"),
        ({"session_secret": "your-session-secret-here"}, "placeholder"),
        ({"engine_api_token": "too-short"}, "ENGINE_API_TOKEN"),
        ({"trusted_proxies": "not-an-ip"}, "TRUSTED_PROXIES"),
    ],
)
def test_settings_validation(tmp_path: Path, overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        make_settings(tmp_path, **overrides)


def test_settings_defaults(tmp_path: Path) -> None:
    s = Settings(session_secret="s" * 40, data_dir=tmp_path, _env_file=None)  # type: ignore[call-arg]
    assert s.resolved_database_url.endswith("/sentinel.db")
    assert s.session_idle_minutes == 30 and s.session_absolute_hours == 12
    # loopback by default: the engine's HTTPS gateway (Step 6b); an empty value trusts no one
    assert [str(n) for n in s.trusted_proxy_networks] == ["127.0.0.1/32", "::1/128"]
    none = Settings(session_secret="s" * 40, trusted_proxies="", _env_file=None)  # type: ignore[call-arg]
    assert none.trusted_proxy_networks == ()
    rel = Settings(session_secret="s" * 40, data_dir=Path("data"), _env_file=None)  # type: ignore[call-arg]
    assert rel.data_dir.is_absolute() and rel.data_dir.name == "data"
    nets = Settings(session_secret="s" * 40, trusted_proxies="10.0.0.1, 192.168.0.0/16", _env_file=None)  # type: ignore[call-arg]
    assert len(nets.trusted_proxy_networks) == 2
