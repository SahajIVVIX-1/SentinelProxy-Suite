from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from sentinel_api.core.clock import clock
from sentinel_api.db.base import Base, UTCDateTime


class LoginAttempt(Base):
    """Login attempts used for rate limiting (persisted so limits survive restarts)."""

    __tablename__ = "login_attempts"
    __table_args__ = (
        Index("ix_login_attempts_ip_time", "ip", "created_at"),
        Index("ix_login_attempts_ip_user_time", "ip", "username", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=clock.now)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    username: Mapped[str] = mapped_column(String(64), nullable=False)  # lower-cased, truncated
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
