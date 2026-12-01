"""Serve the built dashboard (apps/web/dist) at / with an SPA fallback.

- Never shadows the API: anything under /api that no API route matched is a JSON 404.
- Hashed build assets (/assets/*) are cached for a year (`immutable`); index.html and other files
  revalidate on every load (`no-cache`), so a new build is picked up immediately.
- Unknown paths ending in a static-file extension are 404s; other unknown paths return
  index.html so client-side routes (/logs/dns?...) work on reload.
- Only files inside the dist directory are ever served (path traversal is rejected).

Disabled when WEB_DIST_DIR has no index.html (e.g. in development, where Vite serves the UI).
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from sentinel_api.core.errors import error_body

IMMUTABLE = "public, max-age=31536000, immutable"
REVALIDATE = "no-cache"
# A missing file with one of these extensions is a 404, never index.html. Other unknown paths fall back
# to the SPA, including client routes whose last segment contains dots (/clients/192.168.1.5).
STATIC_EXTENSIONS = frozenset(
    {
        "js",
        "mjs",
        "css",
        "map",
        "json",
        "txt",
        "xml",
        "svg",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "avif",
        "ico",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "webmanifest",
        "wasm",
    }
)


def _api_not_found() -> Response:
    return JSONResponse(error_body("not_found", "Not Found"), status_code=404)


def mount_web(app: FastAPI, dist: Path) -> bool:
    """Register the catch-all route if `dist/index.html` exists. Returns whether it was mounted."""
    root = dist.resolve()
    index = root / "index.html"
    if not index.is_file():
        return False

    async def serve(request: Request, path: str) -> Response:
        if path == "api" or path.startswith("api/"):
            return _api_not_found()  # same answer an API without the UI gives, for every method
        if request.method not in ("GET", "HEAD"):
            return JSONResponse(
                error_body("method_not_allowed", "Method Not Allowed"),
                status_code=405,
                headers={"Allow": "GET, HEAD"},
            )
        if path:
            candidate = (root / path).resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                cache = IMMUTABLE if path.startswith("assets/") else REVALIDATE
                return FileResponse(candidate, headers={"Cache-Control": cache})
            if path.startswith("assets/") or path.rsplit(".", 1)[-1].lower() in STATIC_EXTENSIONS:
                return Response(
                    "Not Found",
                    status_code=404,
                    media_type="text/plain",
                    headers={"Cache-Control": REVALIDATE},
                )
        return FileResponse(index, headers={"Cache-Control": REVALIDATE}, media_type="text/html")

    app.add_api_route(
        "/{path:path}",
        serve,
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        include_in_schema=False,
    )
    return True
