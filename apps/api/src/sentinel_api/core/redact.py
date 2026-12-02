"""Redaction of sensitive query parameters in logged URL paths (AUDIT #26).

The engine already redacts before sending (apps/engine/src/proxy/redact.ts, same parameter list);
the API applies it again so a stored path can never carry a token, whatever sent it.
"""

from __future__ import annotations

import re
from typing import Final

SENSITIVE_PARAMS: Final = frozenset(
    {"token", "access_token", "key", "apikey", "password", "pass", "code", "session", "sid", "auth"}
)
REDACTED: Final = "REDACTED"
_PARAM = re.compile(r"([^&=;]*)(=)([^&;]*)")


def _is_sensitive(name: str) -> bool:
    return name.strip().lower() in SENSITIVE_PARAMS


def redact_path(path: str | None) -> str | None:
    """Replace the values of sensitive query parameters with REDACTED; drop the fragment."""
    if path is None:
        return None
    path = path.split("#", 1)[0]
    if "?" not in path:
        return path
    base, query = path.split("?", 1)

    def repl(m: re.Match[str]) -> str:
        return f"{m.group(1)}={REDACTED}" if _is_sensitive(m.group(1)) else m.group(0)

    return f"{base}?{_PARAM.sub(repl, query)}"
