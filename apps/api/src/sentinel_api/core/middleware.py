"""ASGI middleware: request id, security headers, request body size limit, structured access log.

Implemented as plain ASGI (not BaseHTTPMiddleware) so the body limit also applies to streamed
(chunked) bodies that have no Content-Length header.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Iterable

import structlog
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sentinel_api.core.errors import error_body

access_log = structlog.get_logger("sentinel_api.access")

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_DOCS_PATHS = ("/api/docs", "/api/redoc", "/api/v1/openapi.json")

_BASE_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
)
_API_CSP = (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'")
_NO_STORE = (b"cache-control", b"no-store")
# The built dashboard (served at / outside /api): own scripts/styles only. Inline *styles* are allowed
# because Radix/Recharts position elements with style attributes; inline *scripts* are not.
_WEB_CSP = (
    b"content-security-policy",
    b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    b"font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    b"frame-ancestors 'none'",
)
_HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")


class _BodyTooLargeError(HTTPException):
    """Raised from receive(); FastAPI re-raises HTTPException from body parsing, so it becomes a 413."""

    def __init__(self, limit: int) -> None:
        super().__init__(status_code=413, detail=f"Request body exceeds {limit} bytes")


class SecurityMiddleware:
    """Adds X-Request-ID, security headers, a body size cap and one access-log line per request."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int,
        hsts: bool,
        large_body_routes: tuple[tuple[str, int], ...] = (),
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.hsts = hsts
        # (path regex, limit) pairs for the few routes that accept uploads (e.g. 50 MB blocklist files)
        self.large_body_routes = tuple((re.compile(pattern), limit) for pattern, limit in large_body_routes)

    def _limit_for(self, method: str, path: str) -> int:
        if method == "POST":
            for pattern, limit in self.large_body_routes:
                if pattern.fullmatch(path):
                    return limit
        return self.max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = _header(scope, b"x-request-id")
        request_id = incoming if incoming and _REQUEST_ID_RE.fullmatch(incoming) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        structlog.contextvars.bind_contextvars(request_id=request_id)

        path: str = scope.get("path", "")
        limit = self._limit_for(scope.get("method", ""), path)
        started = time.perf_counter()
        status_holder = {"status": 500}
        response_started = False

        # 1) Reject declared oversize bodies before reading anything.
        declared = _header(scope, b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            await self._send_too_large(send, request_id, path, limit)
            self._log(scope, 413, started)
            structlog.contextvars.unbind_contextvars("request_id")
            return

        # 2) Count streamed bytes as they arrive.
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise _BodyTooLargeError(limit)
            return message

        async def send_with_headers(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_holder["status"] = message["status"]
                headers = list(message.get("headers", []))
                headers.extend(self._security_headers(path, request_id))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, limited_receive, send_with_headers)
        except _BodyTooLargeError:
            if not response_started:
                await self._send_too_large(send, request_id, path, limit)
            status_holder["status"] = 413
        finally:
            self._log(scope, status_holder["status"], started)
            structlog.contextvars.unbind_contextvars("request_id")

    def _security_headers(self, path: str, request_id: str) -> Iterable[tuple[bytes, bytes]]:
        yield from _BASE_HEADERS
        yield (b"x-request-id", request_id.encode("ascii"))
        if not path.startswith("/api"):
            yield _WEB_CSP  # web assets set their own Cache-Control (see sentinel_api.web)
        elif not path.startswith(_DOCS_PATHS):  # Swagger/ReDoc pages need scripts and styles
            yield _API_CSP
            yield _NO_STORE
        if self.hsts:
            yield _HSTS

    async def _send_too_large(self, send: Send, request_id: str, path: str, limit: int) -> None:
        body = json.dumps(error_body("payload_too_large", f"Request body exceeds {limit} bytes")).encode(
            "utf-8"
        )
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"connection", b"close"),
            *self._security_headers(path, request_id),
        ]
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    def _log(scope: Scope, status: int, started: float) -> None:
        client = scope.get("client")
        access_log.info(
            "request",
            method=scope.get("method"),
            path=scope.get("path"),  # path only: query strings are never logged
            status=status,
            duration_ms=round((time.perf_counter() - started) * 1000, 2),
            peer=client[0] if client else None,
        )


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key == name:
            return str(value.decode("latin-1"))
    return None
