from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_api.models.audit_event import AuditEvent


async def version(client: Any) -> int:
    res = await client.get("/api/v1/config/version")
    assert res.status_code == 200, res.text
    return int(res.json()["version"])


async def last_event(db: AsyncSession, action: str) -> AuditEvent:
    event = await db.scalar(
        select(AuditEvent)
        .where(AuditEvent.action == action)
        .order_by(AuditEvent.id.desc())
        .execution_options(populate_existing=True)
    )
    assert event is not None, f"no audit event {action}"
    return event


async def count_events(db: AsyncSession, action: str) -> int:
    return len((await db.scalars(select(AuditEvent.id).where(AuditEvent.action == action))).all())


def write_ca(path: Path, *, days: int) -> None:
    """Write a throwaway self-signed CA certificate (no key on disk) valid for `days` more days."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
