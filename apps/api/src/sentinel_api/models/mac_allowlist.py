from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinel_api.core.clock import clock
from sentinel_api.db.base import Base, UTCDateTime

if TYPE_CHECKING:
    from sentinel_api.models.user import User


class MacAllowlistEntry(Base):
    """A device (MAC) a user may log in from (enforced by the engine). MAC stored as aa:bb:cc:dd:ee:ff."""

    __tablename__ = "mac_allowlist"
    __table_args__ = (UniqueConstraint("user_id", "mac", name="uq_mac_allowlist_user_id_mac"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mac: Mapped[str] = mapped_column(String(17), nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)

    user: Mapped[User] = relationship(back_populates="mac_entries", foreign_keys=[user_id])
