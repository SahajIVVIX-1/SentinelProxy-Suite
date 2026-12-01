"""Event log queries (keyset pagination on (ts, id), newest first) and streamed exports."""

from __future__ import annotations

import base64
import csv
import io
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Select, and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel_api.core.errors import AppError
from sentinel_api.models.events import CertEvent, DnsQuery, EngineLog, ProxyRequest

MAX_LIMIT = 500
MAX_EXPORT_ROWS = 1_000_000
EXPORT_CHUNK = 5000

LogModel = type[DnsQuery] | type[ProxyRequest] | type[CertEvent] | type[EngineLog]


@dataclass(frozen=True)
class LogFilters:
    start: datetime | None = None
    end: datetime | None = None
    client_ip: str | None = None
    client_mac: str | None = None
    domain: str | None = None  # substring of qname / host
    action: str | None = None
    kind: str | None = None  # qtype (dns) / method (proxy) / level (engine)
    reason: str | None = None  # reason (dns, proxy) / component (engine)


def encode_cursor(ts: datetime, row_id: int) -> str:
    raw = f"{ts.astimezone(UTC).isoformat()}|{row_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, int]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        ts_raw, id_raw = base64.urlsafe_b64decode(padded.encode()).decode().split("|", 1)
        ts = datetime.fromisoformat(ts_raw)
        return (ts if ts.tzinfo else ts.replace(tzinfo=UTC)), int(id_raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AppError(422, "invalid_cursor", "Malformed cursor") from exc


def _apply_filters(stmt: Select[Any], model: LogModel, f: LogFilters) -> Select[Any]:
    if f.start is not None:
        stmt = stmt.where(model.ts >= f.start)
    if f.end is not None:
        stmt = stmt.where(model.ts <= f.end)
    if model is DnsQuery or model is ProxyRequest:
        if f.client_ip:
            stmt = stmt.where(model.client_ip == f.client_ip)
        if f.client_mac:
            stmt = stmt.where(model.client_mac == f.client_mac.lower())
        if f.action:
            stmt = stmt.where(model.action == f.action)
        if f.reason:
            stmt = stmt.where(model.reason == f.reason)
    if model is DnsQuery:
        if f.domain:
            stmt = stmt.where(DnsQuery.qname.contains(f.domain.lower(), autoescape=True))
        if f.kind:
            stmt = stmt.where(DnsQuery.qtype == f.kind.upper())
    elif model is ProxyRequest:
        if f.domain:
            stmt = stmt.where(ProxyRequest.host.contains(f.domain.lower(), autoescape=True))
        if f.kind:
            stmt = stmt.where(ProxyRequest.method == f.kind.upper())
    elif model is CertEvent:
        if f.domain:
            stmt = stmt.where(CertEvent.host.contains(f.domain.lower(), autoescape=True))
    elif model is EngineLog:
        if f.kind:
            stmt = stmt.where(EngineLog.level == f.kind.lower())
        if f.reason:
            stmt = stmt.where(EngineLog.component == f.reason)
        if f.domain:
            stmt = stmt.where(EngineLog.message.contains(f.domain, autoescape=True))
    return stmt


async def query(
    db: AsyncSession, model: LogModel, filters: LogFilters, *, limit: int, cursor: str | None
) -> tuple[list[Any], str | None]:
    limit = max(1, min(limit, MAX_LIMIT))
    stmt = _apply_filters(select(model), model, filters)
    if cursor:
        cts, cid = decode_cursor(cursor)
        stmt = stmt.where(or_(model.ts < cts, and_(model.ts == cts, model.id < cid)))
    stmt = stmt.order_by(model.ts.desc(), model.id.desc()).limit(limit + 1)
    rows = list((await db.scalars(stmt)).all())
    next_cursor = encode_cursor(rows[limit - 1].ts, rows[limit - 1].id) if len(rows) > limit else None
    return rows[:limit], next_cursor


DNS_EXPORT_COLUMNS = (
    "ts",
    "client_ip",
    "client_mac",
    "qname",
    "qtype",
    "action",
    "reason",
    "rule",
    "upstream",
    "rcode",
    "latency_ms",
    "profile",
    "event_uuid",
)
PROXY_EXPORT_COLUMNS = (
    "ts",
    "client_ip",
    "client_mac",
    "method",
    "host",
    "port",
    "path",
    "status",
    "bytes_in",
    "bytes_out",
    "intercepted",
    "action",
    "reason",
    "latency_ms",
    "event_uuid",
)


def _value(v: Any) -> Any:
    return v.isoformat() if isinstance(v, datetime) else v


async def export_rows(
    sessionmaker: async_sessionmaker[AsyncSession], kind: str, fmt: str, filters: LogFilters
) -> AsyncIterator[bytes]:
    """Yield CSV / NDJSON chunks, oldest first, in id order; at most MAX_EXPORT_ROWS rows.

    Uses its own session: the request's session is closed before a streamed body is sent."""
    model: LogModel = DnsQuery if kind == "dns" else ProxyRequest
    columns = DNS_EXPORT_COLUMNS if kind == "dns" else PROXY_EXPORT_COLUMNS
    if fmt == "csv":
        buf = io.StringIO()
        csv.writer(buf).writerow(columns)
        yield buf.getvalue().encode()
    sent = 0
    last_id = 0
    async with sessionmaker() as db:
        while sent < MAX_EXPORT_ROWS:
            stmt = _apply_filters(select(model), model, filters).where(model.id > last_id).order_by(model.id)
            rows = list((await db.scalars(stmt.limit(min(EXPORT_CHUNK, MAX_EXPORT_ROWS - sent)))).all())
            if not rows:
                break
            last_id = rows[-1].id
            sent += len(rows)
            if fmt == "csv":
                buf = io.StringIO()
                writer = csv.writer(buf)
                for row in rows:
                    writer.writerow([_value(getattr(row, c)) for c in columns])
                yield buf.getvalue().encode()
            else:
                yield "".join(
                    json.dumps({c: _value(getattr(row, c)) for c in columns}, separators=(",", ":")) + "\n"
                    for row in rows
                ).encode()
