from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from sentinel_api.models.user import Role

# Length bounds here are only coarse guards; the real policy lives in core.security
# (so error messages are consistent and also apply to the CLI).


class UserOut(BaseModel):
    """Public view of a user. Never includes the password hash."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: Role
    disabled: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None
    password_changed_at: datetime | None
    has_password: bool = Field(description="False when the account has no usable password and must be reset")


class UserAdminOut(UserOut):
    """Admin view: adds live session count and the legacy-hash warning (never the hash itself)."""

    active_sessions: int = 0
    legacy_bcrypt: bool = Field(
        False, description="True while the stored hash is a v1 bcrypt hash (re-hashed on next login)"
    )


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    role: Role = Role.VIEWER


class UserUpdate(BaseModel):
    role: Role | None = None
    disabled: bool | None = None


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=1, max_length=256)
