from __future__ import annotations

import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, Enum, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinel_api.core.clock import clock
from sentinel_api.db.base import Base, UTCDateTime

if TYPE_CHECKING:
    from sentinel_api.models.mac_allowlist import MacAllowlistEntry
    from sentinel_api.models.session import UserSession


class Role(enum.StrEnum):
    ADMIN = "admin"
    VIEWER = "viewer"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # NOCASE: "Admin" and "admin" are the same account (unique + case-insensitive lookup).
    username: Mapped[str] = mapped_column(String(32, collation="NOCASE"), unique=True, nullable=False)
    # NULL means "no usable password" (e.g. imported with a plaintext legacy password): must be reset.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[Role] = mapped_column(
        Enum(
            Role,
            name="user_role",
            native_enum=False,
            create_constraint=True,
            length=16,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
        default=Role.VIEWER,
    )
    disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=clock.now, onupdate=clock.now
    )
    password_changed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    # Row id in the v1 engine's users.db, for idempotent `import-legacy`.
    legacy_id: Mapped[int | None] = mapped_column(Integer, unique=True, nullable=True)

    @property
    def has_password(self) -> bool:
        return self.password_hash is not None

    @property
    def is_active_admin(self) -> bool:
        return self.role == Role.ADMIN and not self.disabled

    sessions: Mapped[list[UserSession]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )
    mac_entries: Mapped[list[MacAllowlistEntry]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        foreign_keys="MacAllowlistEntry.user_id",
    )
