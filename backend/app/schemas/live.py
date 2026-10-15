"""Schemas for the live change feed (`GET /api/v1/live/updates`).

The feed answers "what changed since your last poll?" so the dashboard can
update in near real time without pushing (WebSocket/SSE) infrastructure: one
small, cursor-based GET per interval replaces the per-page full refetches.

Items are deliberately **slim change summaries**, not the authoritative read
models (`AuthEventResponse`, `AlertResponse`, ...).  They carry exactly the
identifying fields the UI needs to announce a change; the page always
re-reads its authoritative endpoint when the analyst applies the update, so
no page ever renders from this feed alone (never fake or stale data).
"""

from datetime import datetime

from pydantic import BaseModel, Field


class EventChange(BaseModel):
    """A newly ingested authentication event (identified by `id`)."""

    id: int
    timestamp: datetime
    created_at: datetime
    result: str
    username: str | None = None
    source_ip: str
    service: str | None = None


class AlertChange(BaseModel):
    """A newly generated alert (identified by `id`)."""

    id: int
    alert_type: str
    severity: str
    title: str
    status: str
    source_ip: str | None = None
    username: str | None = None
    created_at: datetime


class AlertStatusChange(BaseModel):
    """An alert whose triage status changed (identified by `id` + timestamp).

    ``status_updated_at`` differs for every transition, so a re-emission of
    the same alert after a cursor overlap is distinguishable from a genuine
    second change by the client's deduplication store.
    """

    id: int
    alert_type: str
    severity: str
    title: str
    status: str
    status_updated_at: datetime
    status_updated_by: str | None = None


class SessionChange(BaseModel):
    """An attack session that was created or touched (by `last_seen_at`)."""

    id: int
    session_type: str
    severity: str
    status: str
    event_count: int
    started_at: datetime
    last_seen_at: datetime


class BlacklistChange(BaseModel):
    """A blocklist/whitelist entry that was added or updated (by `updated_at`).

    ``value`` is the human-readable entry (single IP, range or region code).
    Deletions are not directly observable from timestamps; the response
    carries row totals so the client can detect count changes instead.
    """

    id: int
    list_type: str
    entry_type: str
    value: str
    updated_at: datetime


class LiveCounts(BaseModel):
    """Number of items *returned* per section (capped by `limit`)."""

    events: int = 0
    alerts_new: int = 0
    alerts_status: int = 0
    sessions: int = 0
    blacklist: int = 0


class LiveTruncated(BaseModel):
    """Whether more matches existed than the per-section limit allowed.

    A truncated section means the delta is incomplete: the client should
    refresh the affected view from its authoritative endpoint instead of
    merging only the visible subset.
    """

    events: bool = False
    alerts_new: bool = False
    alerts_status: bool = False
    sessions: bool = False
    blacklist: bool = False


class LiveTotals(BaseModel):
    """Current row counts for lists whose deletions timestamps cannot show."""

    blacklist_total: int = 0
    blocklist_total: int = 0
    whitelist_total: int = 0


class LiveUpdatesResponse(BaseModel):
    """Everything that changed after the caller's cursor.

    ``server_time`` is the authoritative cursor to send back as the next
    ``since`` value (never the browser clock).  ``cursor_since`` echoes the
    parsed request cursor (``None`` on the bootstrap call).
    """

    server_time: datetime
    cursor_since: datetime | None = None
    counts: LiveCounts
    truncated: LiveTruncated
    totals: LiveTotals
    events: list[EventChange] = Field(default_factory=list)
    alerts_new: list[AlertChange] = Field(default_factory=list)
    alerts_status: list[AlertStatusChange] = Field(default_factory=list)
    sessions: list[SessionChange] = Field(default_factory=list)
    blacklist: list[BlacklistChange] = Field(default_factory=list)
