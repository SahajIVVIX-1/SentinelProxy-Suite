"""Password hashing and policy, session tokens and CSRF tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

# Argon2id is used for every new hash. Legacy bcrypt hashes (imported from the v1 engine's users.db)
# still verify and are transparently re-hashed to Argon2id on the next successful login.
_hasher = PasswordHash((Argon2Hasher(), BcryptHasher()))

# Verified against when the user does not exist, so unknown usernames take as long as wrong passwords.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
SESSION_TOKEN_BYTES = 32


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    new_hash: str | None = None  # set when the stored hash should be replaced (legacy/outdated params)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, stored_hash: str | None) -> VerifyResult:
    """Constant-ish-time verification; never raises on malformed or legacy input."""
    if not stored_hash:
        _hasher.verify(password, _DUMMY_HASH)
        return VerifyResult(valid=False)
    try:
        valid, updated = _hasher.verify_and_update(password, stored_hash)
    except Exception:  # unknown hash format, bcrypt >72-byte input, corrupt hash...
        _hasher.verify(password, _DUMMY_HASH)
        return VerifyResult(valid=False)
    return VerifyResult(valid=valid, new_hash=updated if valid else None)


def burn_verify_time(password: str) -> None:
    """Spend the same time as a real verification (used for unknown users)."""
    _hasher.verify(password, _DUMMY_HASH)


def is_legacy_hash(stored_hash: str | None) -> bool:
    return bool(stored_hash) and not str(stored_hash).startswith("$argon2")


class PolicyError(ValueError):
    """A username/password did not meet policy; the message is safe to show to users."""


def validate_username(username: str) -> str:
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise PolicyError("Username must be 3-32 characters: letters, digits, '_', '.', '-'")
    return username


def validate_password(password: str, *, username: str | None = None) -> str:
    if not isinstance(password, str):
        raise PolicyError("Password must be a string")
    if len(password) < PASSWORD_MIN_LENGTH:
        raise PolicyError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise PolicyError(f"Password must be at most {PASSWORD_MAX_LENGTH} characters")
    if username is not None and password.casefold() == username.casefold():
        raise PolicyError("Password must not equal the username")
    return password


def new_session_token() -> str:
    """32 random bytes, URL-safe. Only its SHA-256 hash is stored."""
    return secrets.token_urlsafe(SESSION_TOKEN_BYTES)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def csrf_token_for(session_token_hash: str, secret: str) -> str:
    """CSRF token bound to the session: HMAC-SHA256(SESSION_SECRET, 'csrf:' + session hash)."""
    mac = hmac.new(secret.encode("utf-8"), b"csrf:" + session_token_hash.encode("ascii"), hashlib.sha256)
    return base64.urlsafe_b64encode(mac.digest()).rstrip(b"=").decode("ascii")


def constant_time_equals(a: str | None, b: str | None) -> bool:
    if a is None or b is None:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
