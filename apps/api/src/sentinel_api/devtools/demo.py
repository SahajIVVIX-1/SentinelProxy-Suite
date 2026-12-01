"""Demo profile helpers (`pnpm demo`): demo users with generated passwords, only in a demo DATA_DIR.

Credentials live in `<DATA_DIR>/credentials.txt` (gitignored with the rest of data/). They are
generated on first run and printed once; later runs reuse the file. If a demo user's password no
longer matches the file (e.g. the file was edited), the user is reset to the file's password.
"""

from __future__ import annotations

import contextlib
import secrets
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select

from sentinel_api.core import security
from sentinel_api.core.clock import clock
from sentinel_api.core.config import Settings
from sentinel_api.db.session import create_engine, create_sessionmaker
from sentinel_api.devtools.fake_engine import demo_guard_error
from sentinel_api.models.user import Role, User
from sentinel_api.services import user_service
from sentinel_api.services.context import CLI_CONTEXT

DEMO_USERS: tuple[tuple[str, Role], ...] = (("demo-admin", Role.ADMIN), ("demo-viewer", Role.VIEWER))
HEADER = "# SentinelProxy demo accounts (generated; local demo data only)\n"


@dataclass(frozen=True)
class DemoUsersResult:
    credentials: dict[str, str]
    generated: bool  # True when the credentials file was created on this run
    created: list[str]
    reset: list[str]


def parse_credentials(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, _, password = line.partition(":")
        out[name.strip()] = password.strip()
    return out


def _write_credentials(path: Path, credentials: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = HEADER + "".join(f"{name}: {password}\n" for name, password in credentials.items())
    path.write_text(body, encoding="utf-8")
    with contextlib.suppress(OSError):  # Windows ignores POSIX modes
        path.chmod(0o600)


async def ensure_demo_users(settings: Settings, credentials_file: Path | None = None) -> DemoUsersResult:
    if demo_guard_error(settings, force=False):
        raise RuntimeError(
            f"Refusing to create demo accounts: DATA_DIR is {settings.data_dir}, not a folder named 'demo'. "
            "Use `pnpm demo`."
        )
    path = credentials_file or settings.data_dir / "credentials.txt"
    existing = parse_credentials(path.read_text(encoding="utf-8")) if path.is_file() else {}
    generated = not all(name in existing for name, _ in DEMO_USERS)
    credentials = {name: existing.get(name) or secrets.token_urlsafe(18) for name, _ in DEMO_USERS}
    if generated:
        _write_credentials(path, credentials)

    created: list[str] = []
    reset: list[str] = []
    engine = create_engine(settings.resolved_database_url)
    try:
        async with create_sessionmaker(engine)() as db:
            for name, role in DEMO_USERS:
                password = credentials[name]
                user = await db.scalar(select(User).where(User.username == name))
                if user is None:
                    await user_service.create_user(
                        db, actor=None, username=name, password=password, role=role, ctx=CLI_CONTEXT
                    )
                    created.append(name)
                elif (
                    not security.verify_password(password, user.password_hash).valid or user.role is not role
                ):
                    user.password_hash = security.hash_password(password)
                    user.password_changed_at = clock.now()
                    user.role = role
                    user.disabled = False
                    await db.commit()
                    reset.append(name)
    finally:
        await engine.dispose()
    return DemoUsersResult(credentials=credentials, generated=generated, created=created, reset=reset)


def ensure_demo_ca(settings: Settings) -> bool:
    """Write a throwaway, self-signed *demo* root CA certificate so the console's CA card has data.

    Demo DATA_DIR only. The private key is generated in memory and discarded: this certificate can
    never sign anything, so it is useless for interception and harmless to show. Returns True if created.
    """
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from sentinel_api.services.self_audit_service import CA_CERT_RELATIVE

    if demo_guard_error(settings, force=False):
        raise RuntimeError("Refusing to write a demo CA outside a demo DATA_DIR.")
    path = settings.data_dir / CA_CERT_RELATIVE
    if path.exists():
        return False
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "SentinelProxy Demo Root CA (demo only)"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SentinelProxy demo"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=5 * 365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return True
